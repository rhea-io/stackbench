use once_cell::sync::OnceCell;
use prost::Message;
use std::collections::HashMap;
use std::env;
use std::sync::{Arc, Mutex};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/evalsync.rs"));
}

use proto::{ExperimentCommand, ManagerMessage, ServiceState, StateSync};

pub struct ExperimentWorker {
    _context: zmq::Context,
    state_socket: zmq::Socket,
    command_socket: zmq::Socket,
    _experiment_id: String,
    _client_id: String,
    state: ServiceState,
    verbose: bool,
    metadata: HashMap<String, String>,
}

static WORKER: OnceCell<Arc<Mutex<ExperimentWorker>>> = OnceCell::new();

/// Initialize the worker with explicit experiment_id, client_id, and verbose flag.
pub fn init(experiment_id: &str, client_id: &str, verbose: bool) -> Result<(), String> {
    if WORKER.get().is_some() {
        return Err("Worker already initialized".to_string());
    }
    let context = zmq::Context::new();
    let state_socket_path = format!("ipc:///tmp/{}-STATE", experiment_id);
    let state_socket = context.socket(zmq::DEALER).map_err(|e| e.to_string())?;
    state_socket.set_linger(1000).map_err(|e| e.to_string())?;
    state_socket
        .set_identity(client_id.as_bytes())
        .map_err(|e| e.to_string())?;
    state_socket
        .connect(&state_socket_path)
        .map_err(|e| e.to_string())?;
    if verbose {
        eprintln!("[evalsync-worker] state channel: {}", state_socket_path);
    }
    let command_socket_path = format!("ipc:///tmp/{}-COMMAND", experiment_id);
    let command_socket = context.socket(zmq::DEALER).map_err(|e| e.to_string())?;
    command_socket.set_linger(1000).map_err(|e| e.to_string())?;
    command_socket
        .set_identity(client_id.as_bytes())
        .map_err(|e| e.to_string())?;
    command_socket
        .connect(&command_socket_path)
        .map_err(|e| e.to_string())?;
    if verbose {
        eprintln!("[evalsync-worker] command channel: {}", command_socket_path);
    }
    let worker = ExperimentWorker {
        _context: context,
        state_socket,
        command_socket,
        _experiment_id: experiment_id.to_string(),
        _client_id: client_id.to_string(),
        state: ServiceState::Init,
        verbose,
        metadata: HashMap::new(),
    };
    WORKER
        .set(Arc::new(Mutex::new(worker)))
        .map_err(|_| "Failed to set worker".to_string())?;
    Ok(())
}

/// Initialize the worker using environment variables (EVALSYNC_EXPERIMENT_ID, EVALSYNC_CLIENT_ID, EVALSYNC_VERBOSE).
pub fn init_env() -> Result<(), String> {
    let experiment_id = env::var("EVALSYNC_EXPERIMENT_ID")
        .map_err(|_| "EVALSYNC_EXPERIMENT_ID not set".to_string())?;
    let client_id =
        env::var("EVALSYNC_CLIENT_ID").map_err(|_| "EVALSYNC_CLIENT_ID not set".to_string())?;
    let verbose = env::var("EVALSYNC_VERBOSE").unwrap_or_default() == "1";
    init(&experiment_id, &client_id, verbose)
}

fn with_worker<T, F: FnOnce(&mut ExperimentWorker) -> T>(f: F) -> Result<T, String> {
    let arc = WORKER.get().ok_or("Worker not initialized".to_string())?;
    let mut guard = arc.lock().map_err(|_| "Worker lock poisoned".to_string())?;
    Ok(f(&mut guard))
}

fn notify_manager(worker: &mut ExperimentWorker, msg: &str) -> Result<(), String> {
    let message = StateSync {
        state: worker.state as i32,
        error_message: msg.to_string(),
        metadata: worker.metadata.clone(),
    };
    let mut buf = Vec::with_capacity(message.encoded_len());
    message.encode(&mut buf).map_err(|e| e.to_string())?;
    if worker.verbose {
        eprintln!(
            "[evalsync-worker] [+] send message: state={:?} msg={:?}",
            worker.state, msg
        );
    }
    worker
        .state_socket
        .send_multipart([b"", buf.as_slice()], 0)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Set the worker state to READY and notify the manager.
pub fn ready() -> Result<(), String> {
    with_worker(|worker| {
        if worker.verbose {
            eprintln!("[evalsync-worker] API CALL: ready() - current state: {:?}", worker.state);
        }
        if worker.state == ServiceState::Init {
            worker.state = ServiceState::Ready;
            notify_manager(worker, "ready")?;
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: ready() - SUCCESS, transitioned to READY");
            }
            Ok(())
        } else {
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: ready() - FAILED, not in INIT state");
            }
            Err("Worker not in INIT state".to_string())
        }
    })?
}

/// Set the worker state to RUNNING and notify the manager.
pub fn start() -> Result<(), String> {
    with_worker(|worker| {
        if worker.state == ServiceState::Ready {
            worker.state = ServiceState::Running;
            notify_manager(worker, "running")?;
            Ok(())
        } else {
            Err("Worker not in READY state".to_string())
        }
    })?
}

/// Set the worker state to DONE and notify the manager.
pub fn stop() -> Result<(), String> {
    with_worker(|worker| {
        if worker.verbose {
            eprintln!("[evalsync-worker] API CALL: stop() - current state: {:?}", worker.state);
        }
        if worker.state == ServiceState::Running {
            worker.state = ServiceState::Done;
            notify_manager(worker, "done")?;
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: stop() - SUCCESS, transitioned to DONE");
            }
            Ok(())
        } else {
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: stop() - FAILED, not in RUNNING state");
            }
            Err("Worker not in RUNNING state".to_string())
        }
    })?
}

/// Set the worker state to ERROR and notify the manager.
pub fn abort() -> Result<(), String> {
    with_worker(|worker| {
        if worker.state == ServiceState::Running {
            worker.state = ServiceState::Error;
            notify_manager(worker, "error")?;
            Ok(())
        } else {
            Err("Worker not in RUNNING state".to_string())
        }
    })?
}

/// Wait for a BEGIN command from the manager and transition to RUNNING.
pub fn wait_for_start() -> Result<(), String> {
    with_worker(|worker| {
        if worker.verbose {
            eprintln!("[evalsync-worker] API CALL: wait_for_start() - current state: {:?}", worker.state);
        }
        if worker.state == ServiceState::Ready {
            loop {
                let msgs = worker
                    .command_socket
                    .recv_multipart(0)
                    .map_err(|e| e.to_string())?;
                if worker.verbose {
                    eprintln!(
                        "[evalsync-worker] [-] received command: {} bytes",
                        msgs[1].len()
                    );
                }
                let msg = ManagerMessage::decode(&*msgs[1]).map_err(|e| e.to_string())?;
                match ExperimentCommand::try_from(msg.command) {
                    Ok(ExperimentCommand::Begin) => {
                        worker.state = ServiceState::Running;
                        notify_manager(worker, "running")?;
                        if worker.verbose {
                            eprintln!("[evalsync-worker] API CALL: wait_for_start() - SUCCESS, received BEGIN");
                        }
                        return Ok(());
                    }
                    Ok(ExperimentCommand::End) | Ok(ExperimentCommand::Abort) => {
                        worker.state = ServiceState::Error;
                        notify_manager(worker, "error")?;
                        if worker.verbose {
                            eprintln!("[evalsync-worker] API CALL: wait_for_start() - FAILED, received END/ABORT");
                        }
                        return Err("Received END or ABORT before start".to_string());
                    }
                    _ => {}
                }
            }
        } else {
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: wait_for_start() - FAILED, not in READY state");
            }
            Err("Worker not in READY state".to_string())
        }
    })?
}

/// Wait for an END command from the manager and transition to DONE.
pub fn wait_for_stop() -> Result<(), String> {
    with_worker(|worker| {
        if worker.verbose {
            eprintln!("[evalsync-worker] API CALL: wait_for_stop() - current state: {:?}", worker.state);
        }
        if worker.state == ServiceState::Running {
            loop {
                let msgs = worker
                    .command_socket
                    .recv_multipart(0)
                    .map_err(|e| e.to_string())?;
                let msg = ManagerMessage::decode(&*msgs[1]).map_err(|e| e.to_string())?;
                match ExperimentCommand::try_from(msg.command) {
                    Ok(ExperimentCommand::End) => {
                        worker.state = ServiceState::Done;
                        notify_manager(worker, "done")?;
                        if worker.verbose {
                            eprintln!("[evalsync-worker] API CALL: wait_for_stop() - SUCCESS, received END");
                        }
                        return Ok(());
                    }
                    Ok(ExperimentCommand::Begin) | Ok(ExperimentCommand::Abort) => {
                        worker.state = ServiceState::Error;
                        notify_manager(worker, "error")?;
                        if worker.verbose {
                            eprintln!("[evalsync-worker] API CALL: wait_for_stop() - FAILED, received BEGIN/ABORT");
                        }
                        return Err("Received BEGIN or ABORT during stop".to_string());
                    }
                    _ => {}
                }
            }
        } else {
            if worker.verbose {
                eprintln!("[evalsync-worker] API CALL: wait_for_stop() - FAILED, not in RUNNING state");
            }
            Err("Worker not in RUNNING state".to_string())
        }
    })?
}
