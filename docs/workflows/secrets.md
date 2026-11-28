# Secrets

Part of [How Yggdrasil works](../how-it-works.md).

`yggdrasil init` creates the master key; `yggdrasil secret set|get|list|rm`
manages `<name>.age` files. These two commands work on the files directly and
don't need the service. Files and folders with looser permissions than 0600/0700,
or owned by someone else, are refused rather than "fixed". Nothing uses a secret
automatically yet; they're stored for playbooks to come.
