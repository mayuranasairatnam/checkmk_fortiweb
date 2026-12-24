The `plugins` symlink points to `../cmk_addons_plugins` so local Python code can
use `import cmk_addons.plugins.fortiweb` from the repository root.

The MKP builder packages the plug-in sources from `cmk_addons_plugins/fortiweb/`.
It excludes this development directory and its symlink.
