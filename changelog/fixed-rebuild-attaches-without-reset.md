When the hub rebuilds a session's worker after a crash or a lost probe link, it now attaches without reset, so the program on the target keeps running.
A target that attaches only under reset is left detached after such a loss instead: attach it again under reset.
