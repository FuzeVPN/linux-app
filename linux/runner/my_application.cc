// Derived from the Flutter Linux application template (BSD-3-Clause, see
// licenses/Flutter-BSD-3-Clause.txt). FuzeVPN additions: single instance,
// start in the notification area (--minimized), the fuzevpn/window channel
// and desktop notifications.
#include "my_application.h"

#include <flutter_linux/flutter_linux.h>
#ifdef GDK_WINDOWING_WAYLAND
#include <gdk/gdkwayland.h>
#endif
#ifdef GDK_WINDOWING_X11
#include <gdk/gdkx.h>
#endif

#include <cstring>

#include "flutter/generated_plugin_registrant.h"

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  GtkWindow* window;
  FlMethodChannel* window_channel;
  gboolean start_minimized;
  gboolean tray_available;
  gboolean quitting;
  // Watches the StatusNotifier watcher and its hosts while the interface
  // runs, so that a window hidden behind an icon that went away is shown.
  GDBusConnection* session_bus;
  guint watcher_watch_id;
  guint host_unregistered_id;
  guint screen_shield_id;
  guint host_check_id;
  // The watcher had an owner since it was last lost: only a real loss
  // counts, not the initial report of a watcher that never existed.
  gboolean watcher_seen;
  // The first frame decided whether the window starts visible; checks
  // before it would show a window Flutter has not drawn yet.
  gboolean first_frame_done;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

static void present_window(MyApplication* self) {
  if (self->window == nullptr) return;
  gtk_widget_show(GTK_WIDGET(self->window));
  gtk_window_deiconify(self->window);
  gtk_window_present(self->window);
}

// AppIndicator icons are displayed by a StatusNotifier host (KDE, Xfce,
// Cinnamon, MATE, Budgie, Ubuntu's GNOME extension...). Stock GNOME has none:
// the icon is then invisible although its creation succeeded, so the window
// must never be hidden. The watcher can also outlive every host (KDE keeps
// it in kded when the System Tray widget is removed from the panel): a host
// counts only when the watcher reports one registered. Asking the watcher
// itself also covers its absence, since the call then fails.
static gboolean status_notifier_host_present() {
  g_autoptr(GError) error = nullptr;
  g_autoptr(GDBusConnection) bus =
      g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &error);
  if (bus == nullptr) return FALSE;
  g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
      bus, "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher",
      "org.freedesktop.DBus.Properties", "Get",
      g_variant_new("(ss)", "org.kde.StatusNotifierWatcher",
                    "IsStatusNotifierHostRegistered"),
      G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 1000, nullptr,
      &error);
  if (reply == nullptr) return FALSE;
  g_autoptr(GVariant) value = nullptr;
  g_variant_get(reply, "(v)", &value);
  if (value == nullptr ||
      !g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN)) {
    return FALSE;
  }
  return g_variant_get_boolean(value);
}

static gboolean tray_visible(MyApplication* self) {
  return self->tray_available && status_notifier_host_present();
}

// GNOME Shell stops the extension that draws the icons while its lock screen
// is shown, and starts it again on unlock. The name belongs to the Shell
// itself: other desktops, which keep their icons, have no owner for it and
// the call fails at once.
static const char kScreenShieldName[] = "org.gnome.Shell.ScreenShield";
static const char kScreenShieldPath[] = "/org/gnome/ScreenSaver";
static const char kScreenShieldInterface[] = "org.gnome.ScreenSaver";

static gboolean screen_locked(MyApplication* self) {
  if (self->session_bus == nullptr) return FALSE;
  g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
      self->session_bus, kScreenShieldName, kScreenShieldPath,
      kScreenShieldInterface, "GetActive", nullptr, G_VARIANT_TYPE("(b)"),
      G_DBUS_CALL_FLAGS_NO_AUTO_START, 1000, nullptr, nullptr);
  if (reply == nullptr) return FALSE;
  gboolean active = FALSE;
  g_variant_get(reply, "(b)", &active);
  return active;
}

// A window hidden behind the icon must come back when the icon can no longer
// be shown. The check waits a few seconds so that a host that restarts (a
// panel reloading) can register again first, and the window stays hidden.
// While the screen is locked nothing is decided: the unlock checks again.
static gboolean host_check_cb(gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  self->host_check_id = 0;
  if (self->window == nullptr || self->quitting || !self->first_frame_done) {
    return G_SOURCE_REMOVE;
  }
  if (gtk_widget_get_visible(GTK_WIDGET(self->window))) return G_SOURCE_REMOVE;
  if (!tray_visible(self) && !screen_locked(self)) present_window(self);
  return G_SOURCE_REMOVE;
}

static void schedule_host_check(MyApplication* self) {
  if (self->host_check_id != 0) return;
  self->host_check_id = g_timeout_add_seconds(3, host_check_cb, self);
}

static void watcher_appeared_cb(GDBusConnection* connection, const gchar* name,
                                const gchar* name_owner, gpointer user_data) {
  MY_APPLICATION(user_data)->watcher_seen = TRUE;
}

static void watcher_vanished_cb(GDBusConnection* connection, const gchar* name,
                                gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  // The watch reports a missing watcher once at start (stock GNOME, or a
  // panel that starts after the interface): the first frame handles that.
  if (!self->watcher_seen) return;
  self->watcher_seen = FALSE;
  schedule_host_check(self);
}

static void host_unregistered_cb(GDBusConnection* connection,
                                 const gchar* sender_name,
                                 const gchar* object_path,
                                 const gchar* interface_name,
                                 const gchar* signal_name,
                                 GVariant* parameters, gpointer user_data) {
  // Another host may remain: the check asks the watcher again.
  schedule_host_check(MY_APPLICATION(user_data));
}

static void screen_shield_changed_cb(GDBusConnection* connection,
                                     const gchar* sender_name,
                                     const gchar* object_path,
                                     const gchar* interface_name,
                                     const gchar* signal_name,
                                     GVariant* parameters,
                                     gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (!g_variant_is_of_type(parameters, G_VARIANT_TYPE("(b)"))) return;
  gboolean active = FALSE;
  g_variant_get(parameters, "(b)", &active);
  if (active) return;
  // Count the delay from the unlock: a check already waiting could run
  // before the icon is back.
  if (self->host_check_id != 0) {
    g_source_remove(self->host_check_id);
    self->host_check_id = 0;
  }
  schedule_host_check(self);
}

static void watch_status_notifier_hosts(MyApplication* self) {
  g_autoptr(GError) error = nullptr;
  self->session_bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &error);
  if (self->session_bus == nullptr) return;
  self->watcher_watch_id = g_bus_watch_name_on_connection(
      self->session_bus, "org.kde.StatusNotifierWatcher",
      G_BUS_NAME_WATCHER_FLAGS_NONE, watcher_appeared_cb, watcher_vanished_cb,
      self, nullptr);
  self->host_unregistered_id = g_dbus_connection_signal_subscribe(
      self->session_bus, nullptr, "org.kde.StatusNotifierWatcher",
      "StatusNotifierHostUnregistered", "/StatusNotifierWatcher", nullptr,
      G_DBUS_SIGNAL_FLAGS_NONE, host_unregistered_cb, self, nullptr);
  self->screen_shield_id = g_dbus_connection_signal_subscribe(
      self->session_bus, kScreenShieldName, kScreenShieldInterface,
      "ActiveChanged", kScreenShieldPath, nullptr, G_DBUS_SIGNAL_FLAGS_NONE,
      screen_shield_changed_cb, self, nullptr);
}

// The engine reports a window that leaves the screen, not one that was never
// on it: the interface would count as visible until its first opening. The
// engine itself reports that opening.
static void report_hidden(FlView* view) {
  g_autoptr(FlStringCodec) codec = fl_string_codec_new();
  g_autoptr(FlValue) state = fl_value_new_string("AppLifecycleState.hidden");
  g_autoptr(GBytes) message = fl_message_codec_encode_message(
      FL_MESSAGE_CODEC(codec), state, nullptr);
  if (message == nullptr) return;
  fl_binary_messenger_send_on_channel(
      fl_engine_get_binary_messenger(fl_view_get_engine(view)),
      "flutter/lifecycle", message, nullptr, nullptr, nullptr);
}

// Called when the first Flutter frame is received.
static void first_frame_cb(MyApplication* self, FlView* view) {
  self->first_frame_done = TRUE;
  if (self->start_minimized) {
    // Started at login: stay in the notification area. Without a visible
    // icon the window must remain reachable, so it is shown anyway, after
    // the same grace as a lost host: at login the panel's tray applet often
    // registers its host a moment after the watcher and the interface.
    if (!tray_visible(self)) schedule_host_check(self);
    // A failed icon may already have shown it. A window reported hidden by
    // mistake would draw nothing.
    if (!gtk_widget_get_visible(GTK_WIDGET(self->window))) report_hidden(view);
    return;
  }
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

// Closing the window hides it while the notification-area icon exists. The
// VPN is owned by the system service and is not affected either way.
static gboolean window_delete_cb(GtkWidget* widget, GdkEvent* event,
                                 gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->quitting) return FALSE;
  if (tray_visible(self)) {
    gtk_widget_hide(widget);
    return TRUE;
  }
  // No icon: the window is the only place left to quit from. The interface
  // opens its Quit confirmation.
  if (self->window_channel != nullptr) {
    fl_method_channel_invoke_method(self->window_channel, "closeRequested",
                                    nullptr, nullptr, nullptr, nullptr);
  }
  return TRUE;
}

static FlValue* lookup(FlValue* args, const char* key, FlValueType type) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return nullptr;
  }
  FlValue* value = fl_value_lookup_string(args, key);
  if (value == nullptr || fl_value_get_type(value) != type) return nullptr;
  return value;
}

// The only notification of the interface: each one replaces the previous.
static const char kNotificationId[] = "vpn-status";

static void window_method_cb(FlMethodChannel* channel,
                             FlMethodCall* method_call, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  FlValue* args = fl_method_call_get_args(method_call);
  g_autoptr(FlMethodResponse) response = nullptr;

  if (strcmp(method, "show") == 0) {
    present_window(self);
    response = FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
  } else if (strcmp(method, "quit") == 0) {
    self->quitting = TRUE;
    // Nothing corrects it once the interface is closed, and the desktop may
    // keep it. GApplication flushes the bus before it returns.
    g_application_withdraw_notification(G_APPLICATION(self), kNotificationId);
    response = FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
    fl_method_call_respond(method_call, response, nullptr);
    g_application_quit(G_APPLICATION(self));
    return;
  } else if (strcmp(method, "setTrayAvailable") == 0) {
    FlValue* available = lookup(args, "available", FL_VALUE_TYPE_BOOL);
    if (available == nullptr) {
      response = FL_METHOD_RESPONSE(
          fl_method_error_response_new("invalid_argument", nullptr, nullptr));
    } else {
      self->tray_available = fl_value_get_bool(available);
      if (!self->tray_available) present_window(self);
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
    }
  } else if (strcmp(method, "showNotification") == 0) {
    FlValue* title = lookup(args, "title", FL_VALUE_TYPE_STRING);
    FlValue* message = lookup(args, "message", FL_VALUE_TYPE_STRING);
    if (title == nullptr || message == nullptr ||
        strlen(fl_value_get_string(title)) == 0 ||
        strlen(fl_value_get_string(message)) == 0) {
      response = FL_METHOD_RESPONSE(
          fl_method_error_response_new("invalid_argument", nullptr, nullptr));
    } else {
      g_autoptr(GNotification) notification =
          g_notification_new(fl_value_get_string(title));
      g_notification_set_body(notification, fl_value_get_string(message));
      g_autoptr(GIcon) icon = g_themed_icon_new(APPLICATION_ID);
      g_notification_set_icon(notification, icon);
      g_application_send_notification(G_APPLICATION(self), kNotificationId,
                                      notification);
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
    }
  } else if (strcmp(method, "withdrawNotification") == 0) {
    g_application_withdraw_notification(G_APPLICATION(self), kNotificationId);
    response = FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
  } else {
    response = FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
  }
  fl_method_call_respond(method_call, response, nullptr);
}

// Implements GApplication::activate. A second launch activates the running
// instance, which presents its window.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);
  if (self->window != nullptr) {
#ifdef GDK_WINDOWING_WAYLAND
    // Super+H leaves the GTK 3 window mapped on Wayland. The compositor
    // does not report minimization, and deiconify on a mapped surface
    // just calls gdk_window_show. For an explicit second launch, remap
    // the same inactive GtkWindow. Keep its Flutter view and let the
    // compositor decide whether to grant keyboard focus on presentation.
    GtkWidget* widget = GTK_WIDGET(self->window);
    if (GDK_IS_WAYLAND_DISPLAY(gtk_widget_get_display(widget)) &&
        gtk_widget_get_mapped(widget) && !gtk_window_is_active(self->window)) {
      gtk_widget_hide(widget);
    }
#endif
    present_window(self);
    return;
  }
  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  self->window = window;

  gboolean use_header_bar = TRUE;
#ifdef GDK_WINDOWING_X11
  GdkScreen* screen = gtk_window_get_screen(window);
  if (GDK_IS_X11_SCREEN(screen)) {
    const gchar* wm_name = gdk_x11_screen_get_window_manager_name(screen);
    if (g_strcmp0(wm_name, "GNOME Shell") != 0) {
      use_header_bar = FALSE;
    }
  }
#endif
  GtkWidget* title_bar = nullptr;
  if (use_header_bar) {
    GtkHeaderBar* header_bar = GTK_HEADER_BAR(gtk_header_bar_new());
    gtk_widget_show(GTK_WIDGET(header_bar));
    gtk_header_bar_set_title(header_bar, "FuzeVPN");
    gtk_header_bar_set_show_close_button(header_bar, TRUE);
    gtk_window_set_titlebar(window, GTK_WIDGET(header_bar));
    title_bar = GTK_WIDGET(header_bar);
  } else {
    gtk_window_set_title(window, "FuzeVPN");
  }
  gtk_window_set_icon_name(window, APPLICATION_ID);
  gtk_window_set_default_size(window, 1120, 780);
  g_signal_connect(window, "delete-event", G_CALLBACK(window_delete_cb), self);
  watch_status_notifier_hosts(self);

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  GdkRGBA background_color;
  gdk_rgba_parse(&background_color, "#101418");
  fl_view_set_background_color(view, &background_color);
  // The window stops at 360 x 560, its own title bar included. Not with
  // gtk_window_set_geometry_hints: with client-side decorations on Wayland,
  // GTK 3 takes the shadow around the window out of those values, and the
  // window stopped at 308 x 508. GTK keeps every window at least as large as
  // its content asks, on every backend.
  gint title_height = 0;
  if (title_bar != nullptr) {
    gtk_widget_get_preferred_height(title_bar, &title_height, nullptr);
  }
  gtk_widget_set_size_request(GTK_WIDGET(view), 360,
                              MAX(560 - title_height, 1));
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  self->window_channel = fl_method_channel_new(
      fl_engine_get_binary_messenger(fl_view_get_engine(view)),
      "fuzevpn/window", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      self->window_channel, window_method_cb, self, nullptr);

  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out the first argument as it is the binary name.
  self->dart_entrypoint_arguments = g_strdupv(*arguments + 1);
  for (gchar** argument = *arguments + 1; *argument != nullptr; argument++) {
    if (g_strcmp0(*argument, "--minimized") == 0) self->start_minimized = TRUE;
  }

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  // A remote (already running) instance only presents its window.
  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
  // The interface stays alive while hidden in the notification area.
  g_application_hold(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  if (self->host_check_id != 0) {
    g_source_remove(self->host_check_id);
    self->host_check_id = 0;
  }
  if (self->watcher_watch_id != 0) {
    g_bus_unwatch_name(self->watcher_watch_id);
    self->watcher_watch_id = 0;
  }
  if (self->host_unregistered_id != 0 && self->session_bus != nullptr) {
    g_dbus_connection_signal_unsubscribe(self->session_bus,
                                         self->host_unregistered_id);
    self->host_unregistered_id = 0;
  }
  if (self->screen_shield_id != 0 && self->session_bus != nullptr) {
    g_dbus_connection_signal_unsubscribe(self->session_bus,
                                         self->screen_shield_id);
    self->screen_shield_id = 0;
  }
  g_clear_object(&self->session_bus);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  g_clear_object(&self->window_channel);
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {}

MyApplication* my_application_new() {
  // The program name matches the desktop file (com.fuzevpn.FuzeVPN.desktop)
  // so desktops associate windows and notifications with it.
  g_set_prgname(APPLICATION_ID);

  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     static_cast<GApplicationFlags>(0), nullptr));
}
