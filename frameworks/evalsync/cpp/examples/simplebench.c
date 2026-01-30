#include <evalsync.h>

int main() {
  evalsync_init("simple", "client", true);
  evalsync_ready();
  evalsync_wait_for_start();
  evalsync_measure_start();
  evalsync_measure_end();
  evalsync_wait_for_stop();
}
