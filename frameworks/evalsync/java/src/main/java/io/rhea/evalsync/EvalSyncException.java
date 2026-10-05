package io.rhea.evalsync;

public class EvalSyncException extends RuntimeException {
  public EvalSyncException(String message) {
    super(message);
  }

  public EvalSyncException(String message, Throwable cause) {
    super(message, cause);
  }
}
