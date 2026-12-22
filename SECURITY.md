# security

found a bug in this tool itself? scoring wrong, dedupe merging two
different bugs, jira draft leaking something it shouldn't, that kind.

open a GitHub issue. or use the repo's private vulnerability reporting
if it's sensitive. don't paste real researcher reports or tokens into
an issue, make up a small example that still triggers it.

supported: latest version on main. old Forge deployments, update first,
then check if it still happens.

the tool itself: scoring is read-only, the only write path needs
explicit `create=true` + project key and runs as the Jira user.
local MCP and CLI never create anything. no data leaves your machine
except the Jira issue you asked it to file.
