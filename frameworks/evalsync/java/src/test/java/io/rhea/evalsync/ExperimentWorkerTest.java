package io.rhea.evalsync;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import evalsync.Sync.ExperimentCommand;
import evalsync.Sync.ManagerMessage;
import evalsync.Sync.ServiceState;
import evalsync.Sync.StateSync;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.zeromq.ZContext;
import org.zeromq.ZFrame;
import org.zeromq.ZMsg;
import org.zeromq.ZMQ;

final class ExperimentWorkerTest {
  @Test
  void coordinatesReadyMeasureAndDone() throws Exception {
    String experimentId = "evalsync-java-test-" + UUID.randomUUID();
    Path statePath = Path.of("/tmp", experimentId + "-STATE");
    Path commandPath = Path.of("/tmp", experimentId + "-COMMAND");
    String stateEndpoint = "ipc://" + statePath.toString();
    String commandEndpoint = "ipc://" + commandPath.toString();

    try (ZContext context = new ZContext()) {
      ZMQ.Socket stateRouter = context.createSocket(ZMQ.ROUTER);
      ZMQ.Socket commandRouter = context.createSocket(ZMQ.ROUTER);
      stateRouter.setReceiveTimeOut(5000);
      commandRouter.setReceiveTimeOut(5000);
      stateRouter.bind(stateEndpoint);
      commandRouter.bind(commandEndpoint);
      ExperimentWorker worker = new ExperimentWorker(experimentId, "worker-1", false);

      try {
        assertTrue(worker.ready());
        assertState(stateRouter, ServiceState.READY);

        Thread waitThread =
            new Thread(
                () -> {
                  assertTrue(worker.waitForStart());
                });
        waitThread.start();

        commandRouter.send("worker-1".getBytes(StandardCharsets.UTF_8), ZMQ.SNDMORE);
        commandRouter.send(new byte[0], ZMQ.SNDMORE);
        commandRouter.send(
            ManagerMessage.newBuilder().setCommand(ExperimentCommand.BEGIN).build().toByteArray(), 0);
        waitThread.join(5000);
        assertFalse(waitThread.isAlive());

        assertState(stateRouter, ServiceState.RUNNING);
        assertTrue(worker.measureStart());
        assertState(stateRouter, ServiceState.MEASURING);
        assertTrue(worker.measureEnd());
        assertState(stateRouter, ServiceState.MEASURE_DONE);
        assertTrue(worker.end());
        assertState(stateRouter, ServiceState.DONE);
      } finally {
        worker.close();
        deleteIfExists(statePath);
        deleteIfExists(commandPath);
      }
    }
  }

  private static void assertState(ZMQ.Socket stateRouter, ServiceState expected) throws Exception {
    ZMsg frames = ZMsg.recvMsg(stateRouter);
    assertFalse(frames == null || frames.isEmpty());
    ZFrame payload = frames.getLast();
    StateSync state = StateSync.parseFrom(payload.getData());
    assertEquals(expected, state.getState());
  }

  private static void deleteIfExists(Path path) throws Exception {
    Files.deleteIfExists(path);
  }
}
