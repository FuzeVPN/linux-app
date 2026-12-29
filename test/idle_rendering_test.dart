// SPDX-License-Identifier: MPL-2.0
// What the interface draws while nothing happens, against synthetic states:
// no browser, API or VPN is operated. Every frame costs memory and processor
// time when the interface is rendered in software (a virtual machine without
// 3D acceleration), so an idle page draws none and a page that shows a
// running value draws that value only.
import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_exit.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/traffic_statistics.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;

class _App extends AppController {
  _App({bool signedIn = true})
    : super(
        api: fixture.ProbeApi(),
        store: fixture.ProbeStore(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
        window: fixture.ProbeWindow(),
      ) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    if (signedIn) profile = fixture.account;
    locations = [fixture.source, fixture.target];
    selectedLocation = fixture.source;
  }

  final _signedIn = Completer<bool>();
  Duration connected = Duration.zero;
  TrafficStatistics? traffic;
  int trafficReads = 0;
  bool busy = false;

  @override
  Future<void> initialize() async {}
  @override
  Future<void> refreshStealthAvailability() async {}
  @override
  Future<void> refreshAmneziaWg() async {}
  @override
  Duration get connectedDuration => connected;
  @override
  bool get isConnectionBusy => busy;

  // Like the answer of the service, the counters arrive between two frames.
  @override
  Future<TrafficStatistics?> trafficStatistics() {
    trafficReads++;
    return Future.delayed(const Duration(milliseconds: 20), () => traffic);
  }

  @override
  Future<bool> signIn({required String email, required String password}) =>
      _signedIn.future;

  @override
  Future<bool> signInWithBrowser() {
    browserSignInStatus = BrowserSignInStatus.openingBrowser;
    notifyListeners();
    return _signedIn.future;
  }

  void showConnected({DateTime? since}) {
    vpnStatus = VpnStatus.connected;
    activeProtocol = VpnProtocol.openVpn;
    tunnelLocationId = fixture.source.id;
    connectedAt = since;
  }
}

int _frames = 0;
bool _countsFrames = false;

/// The frames drawn while [duration] passes without any input.
Future<int> _framesDuring(WidgetTester tester, Duration duration) async {
  if (!_countsFrames) {
    _countsFrames = true;
    tester.binding.addPersistentFrameCallback((_) => _frames++);
  }
  final before = _frames;
  const step = Duration(milliseconds: 100);
  for (var elapsed = Duration.zero; elapsed < duration; elapsed += step) {
    await tester.pump(step);
  }
  return _frames - before;
}

/// Every recorded picture of the layer tree, with the area it may cover.
Map<ui.Picture, Size> _pictures(WidgetTester tester) {
  final pictures = Map<ui.Picture, Size>.identity();
  void visit(Layer layer) {
    if (layer is PictureLayer && layer.picture != null) {
      pictures[layer.picture!] = layer.canvasBounds.size;
    }
    if (layer is ContainerLayer) {
      for (var child = layer.firstChild; child != null;) {
        visit(child);
        child = child.nextSibling;
      }
    }
  }

  visit(tester.binding.renderViews.single.debugLayer!);
  return pictures;
}

/// The areas recorded again by the frames drawn while [duration] passes: a
/// picture that is not recorded again is drawn from what the engine kept.
Future<List<Size>> _redrawnDuring(
  WidgetTester tester,
  Duration duration, {
  VoidCallback? beforeEachFrame,
}) async {
  final redrawn = <Size>[];
  var known = _pictures(tester);
  const step = Duration(milliseconds: 100);
  for (var elapsed = Duration.zero; elapsed < duration; elapsed += step) {
    beforeEachFrame?.call();
    await tester.pump(step);
    final current = _pictures(tester);
    redrawn.addAll([
      for (final entry in current.entries)
        if (!known.containsKey(entry.key)) entry.value,
    ]);
    known = current;
  }
  return redrawn;
}

Matcher _fitsIn(Size limit) => predicate<Size>(
  (size) => size.width <= limit.width && size.height <= limit.height,
  'fits in $limit',
);

Future<void> _show(WidgetTester tester, _App app) async {
  tester.view.physicalSize = const Size(1120, 780);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  // The first frames open the page or the mandatory sign-in dialog.
  await tester.pump();
  await tester.pump(const Duration(seconds: 1));
  await tester.pump(const Duration(seconds: 1));
}

Future<void> _close(WidgetTester tester, _App app) async {
  await tester.pumpWidget(const SizedBox.shrink());
  // A read of the counters may still be on its way.
  await tester.pump(const Duration(milliseconds: 100));
  expect(tester.takeException(), isNull);
  app.dispose();
}

void main() {
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
  });

  testWidgets('a new second draws the connection time again, not the page', (
    tester,
  ) async {
    final app = _App()
      ..showConnected(since: DateTime.now())
      ..connected = const Duration(minutes: 9, seconds: 57)
      ..traffic = const TrafficStatistics(received: 4096, sent: 2048);
    await _show(tester, app);
    await tester.pump(const Duration(seconds: 2));
    expect(find.text('Durée de connexion : 09:57'), findsOneWidget);
    expect(find.byKey(const ValueKey('connection-traffic-sent')), findsOne);
    final line = tester.getSize(
      find
          .ancestor(
            of: find.text('Durée de connexion : 09:57'),
            matching: find.byType(Row),
          )
          .first,
    );
    var ticks = 0;
    final redrawn = await _redrawnDuring(
      tester,
      const Duration(seconds: 5),
      beforeEachFrame: () {
        if (++ticks % 10 == 0) app.connected += const Duration(seconds: 1);
      },
    );
    // The value went through a change of every digit.
    expect(find.text('Durée de connexion : 10:02'), findsOneWidget);
    expect(redrawn, isNotEmpty);
    expect(redrawn, everyElement(_fitsIn(line)));
    // The line keeps its place when the hours appear.
    app.connected = const Duration(hours: 1, seconds: 3);
    await tester.pump(const Duration(seconds: 1));
    expect(find.text('Durée de connexion : 1:00:03'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await _close(tester, app);
  });

  testWidgets('traffic counters that read the same draw no frame', (
    tester,
  ) async {
    // A tunnel started elsewhere has no start time: only the counters could
    // change on this page.
    final app = _App()
      ..showConnected()
      ..traffic = const TrafficStatistics(received: 4096, sent: 2048);
    await _show(tester, app);
    await tester.pump(const Duration(seconds: 2));
    expect(find.textContaining(RegExp('Reçu : 4,0.Ko')), findsOneWidget);
    // More bytes that still display as the same figures.
    app.traffic = const TrafficStatistics(received: 4100, sent: 2050);
    expect(await _framesDuring(tester, const Duration(seconds: 10)), 0);
    app.traffic = const TrafficStatistics(received: 8192, sent: 2048);
    await tester.pump(const Duration(seconds: 2));
    await tester.pump(const Duration(seconds: 1));
    expect(find.textContaining(RegExp('Reçu : 8,0.Ko')), findsOneWidget);
    await _close(tester, app);
  });

  testWidgets('a hidden window reads nothing, and is up to date when it comes '
      'back', (tester) async {
    final app = _App()
      ..showConnected(since: DateTime.now())
      ..connected = const Duration(seconds: 5)
      ..traffic = const TrafficStatistics(received: 4096, sent: 2048);
    await _show(tester, app);
    await tester.pump(const Duration(seconds: 2));
    final lifecycle = tester.binding.handleAppLifecycleStateChanged;
    lifecycle(AppLifecycleState.inactive);
    lifecycle(AppLifecycleState.hidden);
    final reads = app.trafficReads;
    expect(reads, greaterThan(0));
    await tester.pump(const Duration(minutes: 1));
    expect(app.trafficReads, reads);

    app.connected = const Duration(seconds: 65);
    app.traffic = const TrafficStatistics(received: 8192, sent: 2048);
    lifecycle(AppLifecycleState.inactive);
    lifecycle(AppLifecycleState.resumed);
    expect(app.trafficReads, reads + 1);
    await tester.pump(const Duration(milliseconds: 50));
    await tester.pump();
    expect(find.text('Durée de connexion : 01:05'), findsOneWidget);
    expect(find.textContaining(RegExp('Reçu : 8,0.Ko')), findsOneWidget);
    // The reading goes on at its usual pace.
    await tester.pump(const Duration(seconds: 2));
    expect(app.trafficReads, reads + 2);
    await _close(tester, app);
  });

  for (final builtFirst in [true, false]) {
    testWidgets('a window started hidden reads nothing until it is opened, '
        'page built ${builtFirst ? 'before' : 'after'} the report', (
      tester,
    ) async {
      // The message of the runner and of the engine.
      Future<void> report(String state) =>
          tester.binding.defaultBinaryMessenger.handlePlatformMessage(
            SystemChannels.lifecycle.name,
            SystemChannels.lifecycle.codec.encodeMessage(
              'AppLifecycleState.$state',
            ),
            (_) {},
          );
      expect(tester.binding.lifecycleState, isNull);
      final app = _App()
        ..showConnected(since: DateTime.now())
        ..traffic = const TrafficStatistics(received: 4096, sent: 2048);
      if (!builtFirst) await report('hidden');
      await _show(tester, app);
      // The engine can still ask for a frame, for instance on a resize.
      for (var frame = 0; !builtFirst && frame < 3; frame++) {
        tester.binding.scheduleForcedFrame();
        await tester.pump(const Duration(seconds: 1));
      }
      expect(find.textContaining('Durée de connexion'), findsOneWidget);
      if (builtFirst) await report('hidden');
      final reads = app.trafficReads;
      expect(reads, builtFirst ? isPositive : 0);
      await tester.pump(const Duration(minutes: 1));
      expect(app.trafficReads, reads);

      await report('inactive');
      expect(app.trafficReads, reads + 1);
      await report('resumed');
      expect(app.trafficReads, reads + 1);
      await tester.pump(const Duration(seconds: 2));
      expect(app.trafficReads, reads + 2);
      await _close(tester, app);
    });
  }

  group(
    'a progress indicator draws its own area again, not what is around',
    () {
      Future<void> expectOwnAreaOnly(
        WidgetTester tester,
        Finder indicator,
      ) async {
        // Let the tap and the change of page finish first.
        await tester.pump(const Duration(seconds: 1));
        await tester.pump(const Duration(seconds: 1));
        expect(indicator, findsOneWidget);
        final redrawn = await _redrawnDuring(
          tester,
          const Duration(milliseconds: 500),
        );
        expect(redrawn, isNotEmpty);
        expect(redrawn, everyElement(_fitsIn(tester.getSize(indicator))));
      }

      testWidgets('signing in with an e-mail address', (tester) async {
        final app = _App(signedIn: false);
        await _show(tester, app);
        final submit = find.widgetWithText(FilledButton, 'Se connecter');
        await tester.ensureVisible(submit);
        await tester.tap(submit);
        await tester.pump();
        await expectOwnAreaOnly(
          tester,
          find.descendant(
            of: find.byType(FilledButton),
            matching: find.byType(CircularProgressIndicator),
          ),
        );
        await _close(tester, app);
      });

      testWidgets('opening the browser to sign in', (tester) async {
        final app = _App(signedIn: false);
        await _show(tester, app);
        await tester.tap(find.byKey(const ValueKey('sign-in-browser')));
        await tester.pump();
        await expectOwnAreaOnly(
          tester,
          find.descendant(
            of: find.byKey(const ValueKey('sign-in-browser-waiting')),
            matching: find.byType(CircularProgressIndicator),
          ),
        );
        await _close(tester, app);
      });

      testWidgets('loading the devices', (tester) async {
        final app = _App()
          ..section = AppSection.devices
          ..isLoadingDevices = true;
        await _show(tester, app);
        await expectOwnAreaOnly(tester, find.byType(CircularProgressIndicator));
        await _close(tester, app);
      });

      testWidgets('removing a device', (tester) async {
        final app = _App()
          ..section = AppSection.devices
          ..devices = const [fixture.device]
          ..revokingDeviceId = fixture.device.deviceId;
        await _show(tester, app);
        await expectOwnAreaOnly(tester, find.byType(CircularProgressIndicator));
        await _close(tester, app);
      });

      testWidgets('waiting for a VPN operation before quitting', (
        tester,
      ) async {
        final app = _App()..busy = true;
        await _show(tester, app);
        unawaited(requestAppExit(tester.element(find.byType(Scaffold)), app));
        await tester.pump();
        await expectOwnAreaOnly(tester, find.byType(LinearProgressIndicator));
        await _close(tester, app);
      });
    },
  );
}
