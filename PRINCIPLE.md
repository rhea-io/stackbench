# Software design principles

- Keep socket-mux and libevent-mux as independent adapters over native stack APIs. Share execution support where needed, but never implement one network interface through the other.

- Preserve each TCP/IP engine's native, engine-local descriptor namespace when porting applications; never require process-global descriptor uniqueness or introduce proxy descriptors or per-I/O translation merely to satisfy an application's fd assumptions.
- Keep socket-mux limited to network-stack operations. Never route Linux pipes, eventfds, timerfds, or other control/file descriptors through it, and never merge Linux-fd polling into userspace-stack polling. The Linux backend remains available for native network sockets.
- Keep control-plane notification separate from the socket interface. Require explicit approval before adding hot-path overhead or changing a stack's execution model.
