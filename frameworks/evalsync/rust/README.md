# evalsync

Experiment synchronization library for benchmark coordination via ZeroMQ.

## Usage

```rust
use evalsync::{init, ready, measure_start, measure_end, wait_for_start, wait_for_end};

fn main() -> Result<(), String> {
    // Initialize with experiment ID and client ID
    init("my-experiment", "worker-1", true)?;

    // Signal ready state
    ready()?;

    // Wait for manager to signal start
    wait_for_start()?;

    // ... warmup ...
    measure_start()?;
    // ... measured workload ...
    measure_end()?;
    // ... cleanup ...

    // Wait for manager to signal end
    wait_for_end()?;

    // If measurement end coincides with workload end, you can skip measure_end()
    // and let wait_for_end() transition MEASURING → DONE on END.

    Ok(())
}
```

## Environment Variables

Alternatively, use `init_env()` which reads from environment variables:
- `EVALSYNC_EXPERIMENT_ID` - Experiment identifier
- `EVALSYNC_CLIENT_ID` - Client/worker identifier
- `EVALSYNC_VERBOSE` - Set to "1" for verbose logging


## License

MIT
