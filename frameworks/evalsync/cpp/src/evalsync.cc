#include "evalsync.h"
#include "worker.h"

static ExperimentWorker *worker = nullptr;

int evalsync_init(const char *experiment_id, const char *client_id, bool verbose) {
  if (worker != nullptr) {
    return -1;
  }

  worker = new ExperimentWorker(experiment_id, client_id, verbose);
  return 0;
}

int evalsync_init_env() {
  // read experiment_id and client_id from environment variables
  const char *experiment_id = std::getenv("EVALSYNC_EXPERIMENT_ID");
  const char *client_id = std::getenv("EVALSYNC_CLIENT_ID");
  const char *verbose_env = std::getenv("EVALSYNC_VERBOSE");
  bool verbose = verbose_env != nullptr && std::string(verbose_env) == "1";

  if (experiment_id == nullptr || client_id == nullptr) {
    std::cout << "evalsync_init_env: EVALSYNC_EXPERIMENT_ID and EVALSYNC_CLIENT_ID is not set" << std::endl;
    return -1;
  }

  return evalsync_init(experiment_id, client_id, verbose);
}

int evalsync_fini() {
  // Socket members close before their context, which waits for bounded linger.
  delete worker;
  worker = nullptr;
  return 0;
}

int evalsync_ready() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_ready()" << std::endl;
  }
  int result = worker->ready();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_ready() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}

int evalsync_start() {
  if (worker == nullptr) {
    return -1;
  }

  return worker->start();
}

int evalsync_stop() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_stop()" << std::endl;
  }
  int result = worker->stop();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_stop() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}

int evalsync_abort() {
  if (worker == nullptr) {
    return -1;
  }

  return worker->abort();
}

int evalsync_wait_for_start() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_wait_for_start()" << std::endl;
  }
  int result = worker->wait_for_start();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_wait_for_start() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}

int evalsync_wait_for_stop() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_wait_for_stop()" << std::endl;
  }
  int result = worker->wait_for_end();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_wait_for_stop() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}

int evalsync_measure_start() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_measure_start()" << std::endl;
  }
  int result = worker->measure_start();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_measure_start() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}

int evalsync_measure_end() {
  if (worker == nullptr) {
    return -1;
  }

  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_measure_end()" << std::endl;
  }
  int result = worker->measure_end();
  if (worker->is_verbose()) {
    std::cout << "[evalsync-worker] API CALL: evalsync_measure_end() - "
              << (result == 0 ? "SUCCESS" : "FAILED") << std::endl;
  }
  return result;
}
