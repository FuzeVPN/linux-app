# Local Windows corrections

Based on tray_manager 0.5.3, copied from the previously pinned offline cache.
The original MIT license is retained in LICENSE. No new package is introduced.

- Initialize Windows notification structures before their first use.
- Check icon loading and Shell notification results; propagate failures.
- Restore a visible window and notify Dart when Explorer recovery fails.
- Preserve icon ownership across failed replacements and release menu resources.
- Add a pure notification-state helper tested with simulated Windows calls.

# Local Linux corrections

- Keep the shared AppIndicator constructor on older distributions and
  Ayatana 0.5.94. Suppress its deprecation warning only at the call site.

- `setIcon` accepts a stable `id` (StatusNotifierItem Id, so that hosts keep
  the user's settings across launches) and a `title`, applied with
  `app_indicator_set_title` and as the icon's accessible description.
- `setContextMenu` destroys the menu it replaces instead of leaving it to
  its popup toplevel.
- A checkbox item is created with its final type: no floating `GtkMenuItem`
  is leaked and its disabled state applies to the item shown.

The root pubspec overrides this package with this directory, so clean builds do
not depend on modifications to a generated symlink or a downloaded package cache.
