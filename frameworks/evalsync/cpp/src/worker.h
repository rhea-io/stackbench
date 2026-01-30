#ifndef EVALSYNC_WORKER_H
#define EVALSYNC_WORKER_H

#include <chrono>
#include <format>
#include <string>
#include <zmq.h>
#include <zmq.hpp>
#include <zmq_addon.hpp>

#include "sync.pb.h"
#include "utils.hpp"

class ExperimentWorker {
public:
  ExperimentWorker(const char *experiment_id, const char *client_id,
                   bool verbose)
      : context{1}, state_channel(context, zmq::socket_type::dealer),
        command_channel(context, zmq::socket_type::dealer),
        experiment_id(experiment_id), client_id(client_id), verbose(verbose) {

    std::string identity = std::string(client_id);

    this->state_channel.set(zmq::sockopt::linger, 1000);
    this->state_channel.set(zmq::sockopt::routing_id, identity);

    std::string state_sock_path =
        std::format("ipc:///tmp/{}-STATE", experiment_id);
    this->state_channel.connect(state_sock_path);

    if (this->verbose) {
      std::cerr << getTimestamp() << " [+connect] " << this->experiment_id
                << " connecting to state channel: " << state_sock_path
                << std::endl;
    }

    this->command_channel.set(zmq::sockopt::linger, 1000);
    this->command_channel.set(zmq::sockopt::routing_id, identity);

    std::string command_sock_path =
        std::format("ipc:///tmp/{}-COMMAND", experiment_id);
    this->command_channel.connect(command_sock_path);

    if (this->verbose) {
      std::cerr << getTimestamp() << " [+connect] " << this->experiment_id
                << " connecting to command channel: " << command_sock_path
                << std::endl;
    }

    std::vector<zmq::pollitem_t> items = {
        {this->state_channel, 0, ZMQ_POLLOUT, 0},
        {this->command_channel, 0, ZMQ_POLLOUT, 0}};

    while (true) {
      int rc = zmq::poll(items, std::chrono::seconds(1));
      if (rc > 0) {
        if ((items[0].revents & ZMQ_POLLOUT) &&
            (items[1].revents & ZMQ_POLLOUT)) {
          break;
        }
        if ((items[0].revents & ZMQ_POLLERR) ||
            (items[1].revents & ZMQ_POLLERR)) {
          throw std::runtime_error("Error building zeromq channel");
        }
      } else if (rc < 0) {
        break;
      }
    }
  }

  bool notify_manager() {
    std::vector<zmq::message_t> messages;

    evalsync::StateSync sync_message{};
    sync_message.set_state(this->state);

    messages.emplace_back(zmq::message_t());
    messages.emplace_back(zmq::message_t(sync_message.SerializeAsString()));

    if (this->verbose) {
      std::cerr << getTimestamp() << " [+send] " << this->experiment_id
                << " sending state: " << this->state << std::endl;
    }
    zmq::send_multipart(this->state_channel, messages);
    return 0;
  }

  int ready() {
    if (this->state == evalsync::ServiceState::INIT) {
      this->state = evalsync::ServiceState::READY;
      this->notify_manager();
      return 0;
    } else {
      return -1;
    }
  }

  int start() {
    if (this->state == evalsync::ServiceState::READY) {
      this->state = evalsync::ServiceState::RUNNING;
      this->notify_manager();
      return 0;
    } else {
      return -1;
    }
  }

  int stop() {
    if (this->state == evalsync::ServiceState::MEASURING) {
      // Merge measurement end with workload end.
      this->measurement_completed = true;
      this->state = evalsync::ServiceState::DONE;
      this->notify_manager();
      return 0;
    } else if (this->state == evalsync::ServiceState::MEASURE_DONE) {
      if (!this->measurement_completed) {
        return -1;
      }
      this->state = evalsync::ServiceState::DONE;
      this->notify_manager();
      return 0;
    } else if (this->state == evalsync::ServiceState::DONE) {
      // Already done - idempotent success
      return 0;
    } else {
      return -1;
    }
  }

  int abort() {
    if (this->state == evalsync::ServiceState::RUNNING ||
        this->state == evalsync::ServiceState::MEASURING ||
        this->state == evalsync::ServiceState::MEASURE_DONE) {
      this->state = evalsync::ServiceState::ERROR;
      this->notify_manager();
      return 0;
    } else {
      return -1;
    }
  }

  int measure_start() {
    // Allow transition from READY (for servers with no warmup) or RUNNING
    if (this->state == evalsync::ServiceState::READY) {
      // Auto-transition through RUNNING for servers with no warmup
      this->state = evalsync::ServiceState::RUNNING;
      this->notify_manager();
    }
    if (this->state == evalsync::ServiceState::RUNNING) {
      this->state = evalsync::ServiceState::MEASURING;
      this->measurement_started = true;
      this->measurement_completed = false;
      this->notify_manager();
      return 0;
    } else {
      return -1;
    }
  }

  int measure_end() {
    if (this->state == evalsync::ServiceState::MEASURING) {
      this->state = evalsync::ServiceState::MEASURE_DONE;
      this->measurement_completed = true;
      this->notify_manager();
      return 0;
    } else {
      return -1;
    }
  }

  int wait_for_start() {
    if (this->state == evalsync::ServiceState::READY) {
      while (this->state != evalsync::ServiceState::RUNNING) {
        while (true) {
          try {
            evalsync::ManagerMessage manager_message;
            std::vector<zmq::message_t> recv_msgs;

            auto result = zmq::recv_multipart(this->command_channel,
                                              std::back_inserter(recv_msgs));
            if (!result) {
              continue;
            }

            if (this->verbose) {
              std::cerr << getTimestamp() << " [-recv] " << this->experiment_id
                        << " recv " << recv_msgs.size() << " raw message"
                        << std::endl;
            }

            if (!manager_message.ParseFromArray(
                    recv_msgs[1].data(),
                    static_cast<int>(recv_msgs[1].size()))) {
              continue;
            }

            if (this->verbose) {
              std::cerr << getTimestamp() << " [-recv] " << this->experiment_id
                        << " recv command: " << manager_message.command()
                        << std::endl;
            }

            if (manager_message.command() ==
                evalsync::ExperimentCommand::BEGIN) {
              this->state = evalsync::ServiceState::RUNNING;
              this->notify_manager();
              return 0;
            } else if (manager_message.command() ==
                           evalsync::ExperimentCommand::END ||
                       manager_message.command() ==
                           evalsync::ExperimentCommand::ABORT) {
              this->state = evalsync::ServiceState::ERROR;
              this->notify_manager();
              return -1;
            }

          } catch (const zmq::error_t &e) {
            std::cerr << "ZMQ error: " << e.what() << std::endl;
          } catch (const std::exception &e) {
            std::cerr << "Error: " << e.what() << std::endl;
          }
        }
      }
    }
    return -1;
  }

  int wait_for_end() {
    if (this->state == evalsync::ServiceState::MEASURING ||
        (this->state == evalsync::ServiceState::MEASURE_DONE &&
         this->measurement_completed)) {
      while (this->state != evalsync::ServiceState::DONE) {
        while (true) {
          try {
            evalsync::ManagerMessage manager_message;
            std::vector<zmq::message_t> recv_msgs;

            auto result = zmq::recv_multipart(this->command_channel,
                                              std::back_inserter(recv_msgs));
            if (!result) {
              continue;
            }

            if (!manager_message.ParseFromArray(
                    recv_msgs[1].data(),
                    static_cast<int>(recv_msgs[1].size()))) {
              continue;
            }

            if (manager_message.command() == evalsync::ExperimentCommand::END) {
              if (this->state == evalsync::ServiceState::MEASURING) {
                this->measurement_completed = true;
              }
              this->state = evalsync::ServiceState::DONE;
              this->notify_manager();
              return 0;
            } else if (manager_message.command() ==
                           evalsync::ExperimentCommand::BEGIN ||
                       manager_message.command() ==
                           evalsync::ExperimentCommand::ABORT) {
              this->state = evalsync::ServiceState::ERROR;
              this->notify_manager();
              return -1;
            }

          } catch (const zmq::error_t &e) {
            std::cerr << "ZMQ error: " << e.what() << std::endl;
          } catch (const std::exception &e) {
            std::cerr << "Error: " << e.what() << std::endl;
          }
        }
      }
    }
    return -1;
  }

  bool is_verbose() const {
    return verbose;
  }

private:
  evalsync::ServiceState state{evalsync::ServiceState::INIT};
  zmq::context_t context;
  zmq::socket_t state_channel;
  zmq::socket_t command_channel;
  std::string client_id;
  std::string experiment_id;
  bool verbose{false};
  bool measurement_started{false};
  bool measurement_completed{false};
};

#endif
