package io.rhea.evalsync;

import com.google.protobuf.InvalidProtocolBufferException;
import evalsync.Sync.ExperimentCommand;
import evalsync.Sync.ManagerMessage;
import evalsync.Sync.ServiceState;
import evalsync.Sync.StateSync;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import org.zeromq.ZContext;
import org.zeromq.ZFrame;
import org.zeromq.ZMsg;
import org.zeromq.ZMQ;

public final class ExperimentWorker implements AutoCloseable {
  private final ZContext context;
  private final ZMQ.Socket stateSocket;
  private final ZMQ.Socket commandSocket;
  private final boolean verbose;
  private final Map<String, String> metadata = new HashMap<String, String>();
  private ServiceState state = ServiceState.INIT;
  private boolean measurementCompleted;

  public ExperimentWorker(String experimentId, String clientId, boolean verbose) {
    this.verbose = verbose || "1".equals(System.getenv("EVALSYNC_VERBOSE"));
    this.context = new ZContext();
    this.stateSocket = context.createSocket(ZMQ.DEALER);
    this.commandSocket = context.createSocket(ZMQ.DEALER);

    String stateEndpoint = endpoint(experimentId, "STATE");
    String commandEndpoint = endpoint(experimentId, "COMMAND");
    byte[] identity = clientId.getBytes(StandardCharsets.UTF_8);
    this.stateSocket.setLinger(1000);
    this.stateSocket.setIdentity(identity);
    this.stateSocket.connect(stateEndpoint);

    this.commandSocket.setLinger(1000);
    this.commandSocket.setIdentity(identity);
    this.commandSocket.connect(commandEndpoint);

    if (this.verbose) {
      System.err.println("[evalsync-worker] state channel: " + stateEndpoint);
      System.err.println("[evalsync-worker] command channel: " + commandEndpoint);
    }
  }

  public static ExperimentWorker fromEnvironment() {
    String experimentId = getenvRequired("EVALSYNC_EXPERIMENT_ID");
    String clientId = getenvRequired("EVALSYNC_CLIENT_ID");
    boolean verbose = "1".equals(System.getenv("EVALSYNC_VERBOSE"));
    return new ExperimentWorker(experimentId, clientId, verbose);
  }

  public ServiceState state() {
    return state;
  }

  public void putMetadata(String key, String value) {
    metadata.put(key, value);
  }

  public boolean ready() {
    if (state != ServiceState.INIT) {
      return false;
    }
    state = ServiceState.READY;
    notifyManager("ready");
    return true;
  }

  public boolean waitForStart() {
    if (state != ServiceState.READY) {
      return false;
    }

    while (state == ServiceState.READY) {
      ManagerMessage message = receiveManagerMessage();
      ExperimentCommand command = message.getCommand();
      if (command == ExperimentCommand.BEGIN) {
        state = ServiceState.RUNNING;
        notifyManager("running");
        return true;
      }
      if (command == ExperimentCommand.END || command == ExperimentCommand.ABORT) {
        state = ServiceState.ERROR;
        notifyManager("error");
        return false;
      }
    }
    return false;
  }

  public boolean measureStart() {
    if (state == ServiceState.READY) {
      state = ServiceState.RUNNING;
      notifyManager("running");
    }
    if (state != ServiceState.RUNNING) {
      return false;
    }
    state = ServiceState.MEASURING;
    measurementCompleted = false;
    notifyManager("measuring");
    return true;
  }

  public boolean measureEnd() {
    if (state != ServiceState.MEASURING) {
      return false;
    }
    state = ServiceState.MEASURE_DONE;
    measurementCompleted = true;
    notifyManager("measure_done");
    return true;
  }

  public boolean end() {
    if (state == ServiceState.DONE) {
      return true;
    }
    if (state == ServiceState.MEASURING) {
      measurementCompleted = true;
      state = ServiceState.DONE;
      notifyManager("done");
      return true;
    }
    if (state == ServiceState.MEASURE_DONE) {
      if (!measurementCompleted) {
        return false;
      }
      state = ServiceState.DONE;
      notifyManager("done");
      return true;
    }
    return false;
  }

  public boolean abort(String message) {
    if (state == ServiceState.DONE || state == ServiceState.ERROR) {
      return false;
    }
    state = ServiceState.ERROR;
    notifyManager(message);
    return true;
  }

  public void notifyManager(String message) {
    StateSync sync =
        StateSync.newBuilder()
            .setState(state)
            .setErrorMessage(message)
            .putAllMetadata(metadata)
            .build();
    if (verbose) {
      System.err.println("[evalsync-worker] [+] send state=" + state + " message=" + message);
    }
    stateSocket.send(new byte[0], ZMQ.SNDMORE);
    stateSocket.send(sync.toByteArray(), 0);
  }

  @Override
  public void close() {
    context.destroySocket(stateSocket);
    context.destroySocket(commandSocket);
    context.close();
  }

  private ManagerMessage receiveManagerMessage() {
    ZMsg frames = ZMsg.recvMsg(commandSocket);
    if (frames == null || frames.isEmpty()) {
      throw new EvalSyncException("received empty evalsync manager message");
    }
    ZFrame payloadFrame = frames.getLast();
    byte[] payload = payloadFrame.getData();
    try {
      ManagerMessage message = ManagerMessage.parseFrom(payload);
      if (verbose) {
        System.err.println("[evalsync-worker] [-] received command=" + message.getCommand());
      }
      return message;
    } catch (InvalidProtocolBufferException e) {
      throw new EvalSyncException("failed to parse evalsync manager message", e);
    }
  }

  private static String endpoint(String experimentId, String suffix) {
    return "ipc:///tmp/" + experimentId + "-" + suffix;
  }

  private static String getenvRequired(String key) {
    String value = System.getenv(key);
    if (value == null || value.isEmpty()) {
      throw new EvalSyncException(key + " is not set");
    }
    return value;
  }
}
