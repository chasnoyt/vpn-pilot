# internal/process

`Runner` is the only supported way for supervisor code to spawn long-lived
children. Do not add direct `exec.Command` supervision loops in activators or
orchestrator code.

Process-tree contract:

- Windows children are started in a new process group and assigned to a Job
  Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
- Unix children are started in a new process group.
- Context cancellation first follows the configured graceful shutdown strategy
  (`CTRL_BREAK` on Windows for sing-box), then escalates to killing the whole
  process tree after `ShutdownTimeout`.
- Tests that spawn processes should cancel their context in `t.Cleanup` and
  wait for the runner to return before removing temp directories.

Short-lived discovery probes may use `exec.CommandContext` directly when their
context bounds the command and they do not supervise descendants.
