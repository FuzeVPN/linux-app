// SPDX-License-Identifier: MPL-2.0
// A window of the Linux application on a simulated clock, with the synthetic
// service and account of linux_service.dart. The commands it sends to the
// service are counted.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/main.dart';

import 'linux_service.dart';

/// A computer with a signed-in account and a registered device, whose window
/// opens on a simulated clock.
class LinuxOpening {
  LinuxOpening(
    this.tester, {
    this.protocol = 'wireguard',
    bool launch = true,
    bool enrolled = true,
  }) {
    simulateTurns(tester.pump);
    computer = LinuxComputer(protocol: protocol);
    if (enrolled) {
      computer.enrolled(
        'dev_1',
        openVpn: true,
        amneziaWg: protocol == 'amneziawg',
      );
    }
    if (launch) service.records['auto_connect_on_launch'] = 'true';
  }

  final WidgetTester tester;
  final String protocol;
  late final LinuxComputer computer;
  late AppController app;

  LinuxService get service => computer.service;
  AccountServer get server => computer.server;
  String get channel => protocol == 'openvpn' ? 'openvpn' : 'wireguard';

  /// A protection without a tunnel, as after a restart of the computer.
  void blocked({bool resumable = false, bool resumes = true}) => service
    ..protection = channel
    ..phase = 'prepared'
    ..resumable = resumable
    ..resumes = resumes;

  void preparedElsewhere() {
    blocked();
    service.preparing = true;
  }

  void heldByAnotherAccount() => service
    ..connected('wireguard')
    ..ownedByAnother = true;

  Future<void> open() {
    app = computer.window();
    return run(app.initialize());
  }

  Future<void> run(Future<void> action) async {
    var done = false;
    final running = action.whenComplete(() => done = true);
    // Most of it needs no time at all; a failed attempt waits a little.
    for (var turn = 0; turn < 860 && !done; turn++) {
      await tester.pump(turn < 800 ? null : const Duration(seconds: 1));
    }
    expect(done, isTrue);
    await running;
    await settle();
  }

  /// The same, with the window itself.
  Future<void> show() async {
    tester.view.physicalSize = const Size(1280, 1400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    service.records['app_language'] = 'fr';
    app = computer.window();
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await until(() => app.isInitialized);
    await pass(const Duration(seconds: 1));
  }

  Future<void> hide() async {
    await tester.pumpWidget(const SizedBox.shrink());
    close();
  }

  void close() => computer.closeWindow(app);

  Future<void> pass(Duration duration) async {
    for (var left = duration; left > Duration.zero;) {
      const second = Duration(seconds: 1);
      final step = left < second ? left : second;
      computer.now = computer.now.add(step);
      await tester.pump(step);
      left -= step;
    }
    await settle(20);
  }

  Future<void> announce(ServiceTunnelEvent event) =>
      computer.announce(app, event);

  Future<void> events() async {
    await computer.connectivity(app, WindowsConnectivityEvent.networkAvailable);
    await computer.connectivity(app, WindowsConnectivityEvent.systemResumed);
  }

  int _count(Iterable<String> names) => computer.events
      .where((event) => names.any((name) => event.endsWith('.$name')))
      .length;
  int get connections => _count(const [
    'connect',
    'connectStealth',
    'connectAmneziaWG',
    'importAndConnect',
  ]);
  int get resumptions => _count(const ['reconnect']);
  int get stops => _count(const ['disconnect', 'disconnectAll']);
  int get commands =>
      connections +
      resumptions +
      stops +
      _count(const ['prepareConnection', 'suspendForMigration']);

  void expectNoCommand() => expect(commands, 0, reason: '${computer.events}');

  void expectOneConnection() {
    expect(connections, 1, reason: '${computer.events}');
    expect(stops, 0);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.errorMessage, isNull);
  }
}
