#ifndef WORKER_H
#define WORKER_H

/* Privileged root kernel worker loop (speaks strict double-validated IPC over stdin/stdout) */
int run_privileged_worker(void);

#endif /* WORKER_H */

