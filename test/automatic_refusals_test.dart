// SPDX-License-Identifier: MPL-2.0
// The automatic protocol and the refusals of the server: which step follows
// each of them, and what the window says when nothing connects.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/linux_opening.dart';
import 'support/linux_service.dart';

const _wg = 'connect';
const _awg = 'connectAmneziaWG';
const _stealth = 'connectStealth';
const _timeout = 'tunnel_handshake_timeout';
const _allFailed =
    'Aucun protocole n’a pu établir la connexion, Stealth compris.';

/// Refusals of one profile, then those of the account or of the device.
final _ofProfile = [
  refusal(404, 'not_found'),
  refusal(429, 'rate_limited'),
  refusal(429, 'rate_limited', 120),
  refusal(500, 'server_error'),
  refusal(500, 'server_error', 120),
  refusal(503, 'node_unavailable'),
  refusal(503, 'node_unavailable', 120),
  refusal(503, 'capacity_unavailable'),
  refusal(409, 'server_full'),
];
final _ofAccount = [
  refusal(401, 'unauthorized'),
  refusal(403, 'email_verification_required'),
  refusal(403, 'subscription_required'),
  refusal(409, 'device_exists'),
];

String _name(ApiException answer) =>
    '${answer.statusCode} ${answer.errorCode}'
    '${answer.retryAfterSeconds == null ? '' : ', with a wait'}';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  void check(
    String name,
    Future<void> Function(LinuxOpening o, LinuxComputer it) body, {
    bool enrolled = true,
    bool stealth = true,
  }) => testWidgets(name, (tester) async {
    final o = LinuxOpening(
      tester,
      protocol: 'auto',
      launch: false,
      enrolled: enrolled,
    );
    o.service.amneziaWgEngine = o.server.amneziaWgOffered = true;
    o.service.stealthEngine = o.server.stealthOffered = stealth;
    await body(o, o.computer);
    o.close();
  });

  // A connection registers the device again with its key, and the background
  // preparation attaches the profile.
  void refuseWireGuard(LinuxComputer it, ApiException answer) =>
      it.server.refusals
        ..['register'] = answer
        ..['attach wireguard'] = answer;

  List<String> attempts(LinuxComputer it) => [
    for (final event in it.events)
      if (event.startsWith('wireguard.connect')) event.split('.').last,
  ];

  Future<AppController> opened(LinuxOpening o) async {
    await o.open();
    return o.app;
  }

  void expectOneDevice(LinuxComputer it) {
    expect(it.binding, 'dev_1');
    expect(it.server.devicesOfAccount, ['dev_1']);
    expect(it.service.identities, 0);
    expect(it.service.amneziaWgIdentities, 0);
  }

  group('the WireGuard profile is refused,', () {
    for (final answer in [
      ..._ofProfile,
      refusal(409, 'wireguard_profile_exists'),
    ]) {
      check('${_name(answer)}: AmneziaWG connects', (o, it) async {
        refuseWireGuard(it, answer);
        final app = await opened(o);
        final reads = it.server.catalogueReads;
        await o.run(app.quickConnect());
        expect(attempts(it), [_awg]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.amneziaWgActive, isTrue);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(app.errorMessage, isNull);
        // The server and the protocols are still those of the user, and the
        // network has nothing to do with it.
        expect(app.selectedLocation?.id, alpha.id);
        expect(it.server.catalogueReads, reads);
        expect(it.service.blocked, isEmpty);
        expectOneDevice(it);
      });
    }

    for (final answer in _ofAccount) {
      check('${_name(answer)}: nothing else is tried', (o, it) async {
        refuseWireGuard(it, answer);
        final app = await opened(o);
        await o.run(app.quickConnect());
        expect(attempts(it), isEmpty);
        expect(it.events, isNot(contains('attach amneziawg')));
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.deviceEnrollmentIssue, isNotNull);
      });
    }

    check('AmneziaWG too: its refusal is shown, without Stealth', (
      o,
      it,
    ) async {
      refuseWireGuard(it, refusal(503, 'node_unavailable'));
      it.server.refusals['attach amneziawg'] = refusal(503, 'node_unavailable');
      final app = await opened(o);
      await o.run(app.quickConnect());
      expect(attempts(it), isEmpty);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.nodeUnavailable,
      );
      expect(
        app.deviceEnrollmentIssue?.refusal?.step,
        VpnProtocolPreference.amneziaWg,
      );
      expect(app.deviceEnrollmentIssue?.refusal?.locationId, alpha.id);
    });

    check(
      'a server without room is left only once nothing connects',
      stealth: false,
      (o, it) async {
        refuseWireGuard(it, refusal(409, 'server_full'));
        it.service.failures[_awg] = _timeout;
        final app = await opened(o);
        final reads = it.server.catalogueReads;
        await o.run(app.quickConnect());
        expect(attempts(it), [_awg]);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.serverFull,
        );
        expect(it.server.catalogueReads, greaterThan(reads));
      },
    );

    check('two capacity refusals refresh the catalogue once', (o, it) async {
      refuseWireGuard(it, refusal(409, 'server_full'));
      it.server.refusals['attach amneziawg'] = refusal(
        503,
        'capacity_unavailable',
      );
      final app = await opened(o);
      final reads = it.server.catalogueReads;
      await o.run(app.quickConnect());
      expect(attempts(it), isEmpty);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.capacityUnavailable,
      );
      expect(it.server.catalogueReads, reads + 1);
    });

    check(
      'stopping AmneziaWG discards the pending WireGuard catalogue refresh',
      (o, it) async {
        refuseWireGuard(it, refusal(409, 'server_full'));
        final app = await opened(o);
        final reads = it.server.catalogueReads;
        it.service.holdConnections = true;
        final connecting = app.quickConnect();
        await until(() => it.service.connectionHeld);
        expect(attempts(it), [_awg]);
        it.service.holdConnections = false;
        await o.run(app.disconnectVpn());
        await connecting;
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(it.server.catalogueReads, reads);

        // A later failure must not run the previous command's deferred refresh.
        refuseWireGuard(it, refusal(403, 'email_verification_required'));
        await o.run(app.quickConnect());
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.emailVerificationRequired,
        );
        expect(it.server.catalogueReads, reads);
        expect(app.selectedLocation?.id, alpha.id);
      },
    );

    check('a limit leaves the Stealth entries received earlier usable', (
      o,
      it,
    ) async {
      final first = await opened(o);
      it.service.failures
        ..[_wg] = _timeout
        ..[_awg] = _timeout;
      await o.run(first.quickConnect());
      expect(first.stealthActive, isTrue);
      await o.run(first.disconnectVpn());
      it.closeWindow(first);

      // The next day, on another network.
      it.now = it.now.add(const Duration(hours: 24));
      it.service.blocked.clear();
      it.events.clear();
      it.server.refusals
        ..['attach wireguard'] = refusal(429, 'rate_limited', 300)
        ..['attach amneziawg'] = refusal(429, 'rate_limited', 300)
        ..['stealth'] = refusal(429, 'rate_limited', 300);
      final app = await opened(o);
      await o.run(app.quickConnect());
      expect(attempts(it), [_wg, _awg, _stealth]);
      expect(app.stealthActive, isTrue);
    });
  });

  group('the AmneziaWG profile is refused after WireGuard timed out,', () {
    for (final answer in [
      ..._ofProfile,
      refusal(409, 'amneziawg_profile_exists'),
      // An answer this version cannot read.
      const ApiException(
        statusCode: 502,
        errorCode: 'invalid_amneziawg_profile',
      ),
    ]) {
      check('${_name(answer)}: Stealth connects, and first next time', (
        o,
        it,
      ) async {
        it.service.failures[_wg] = _timeout;
        it.server.refusals['attach amneziawg'] = answer;
        final app = await opened(o);
        await o.run(app.quickConnect());
        expect(attempts(it), [_wg, _stealth]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(app.selectedLocation?.id, alpha.id);
        expect(it.service.blocked, {'wireguard'});

        await o.run(app.disconnectVpn());
        it.events.clear();
        await o.run(app.quickConnect());
        expect(attempts(it), [_stealth]);
        expect(app.vpnStatus, VpnStatus.connected);
        expectOneDevice(it);
      });
    }

    for (final answer in _ofAccount) {
      check('${_name(answer)}: nothing else is tried', (o, it) async {
        it.service.failures[_wg] = _timeout;
        it.server.refusals['attach amneziawg'] = answer;
        final app = await opened(o);
        await o.run(app.quickConnect());
        expect(attempts(it), [_wg]);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.deviceEnrollmentIssue, isNotNull);
      });
    }

    for (final answer in [
      refusal(503, 'node_unavailable'),
      refusal(409, 'amneziawg_version_unsupported'),
    ]) {
      check(
        '${_name(answer)}, no Stealth: WireGuard, skipped on this network, is '
        'tried again',
        stealth: false,
        (o, it) async {
          it.service.blocked.add('wireguard');
          it.server.refusals['attach amneziawg'] = answer;
          final app = await opened(o);
          await o.run(app.quickConnect());
          expect(attempts(it), [_wg]);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(it.service.blocked, isEmpty);
        },
      );
    }
  });

  // Moved by another computer since the list of the devices was read.
  check('an AmneziaWG profile of another server: nothing else is tried', (
    o,
    it,
  ) async {
    it.service.failures[_wg] = _timeout;
    final app = await opened(o);
    it.server.onRequest = (request) {
      if (request == 'attach amneziawg') {
        it.server.enrolled('dev_1', at: beta);
      }
    };
    await o.run(app.quickConnect());
    expect(attempts(it), [_wg]);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.errorMessage, contains('mise à jour de FuzeVPN'));
  });

  group('the Stealth entries are refused after both timed out,', () {
    for (final answer in [..._ofProfile, ..._ofAccount]) {
      check('${_name(answer)}: the window says why', (o, it) async {
        it.service.failures
          ..[_wg] = _timeout
          ..[_awg] = _timeout;
        it.server.refusals['stealth'] = answer;
        final app = await opened(o);
        await o.run(app.quickConnect());
        expect(attempts(it), [_wg, _awg]);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(
          app.deviceEnrollmentIssue != null || app.errorMessage != null,
          isTrue,
        );
      });
    }
  });

  group('both direct protocols are known to be blocked,', () {
    check('Stealth fails: they are tried again before giving up', (
      o,
      it,
    ) async {
      it.service
        ..blocked.addAll(['wireguard', 'amneziawg'])
        ..failures[_stealth] = 'stealth_entries_failed';
      final app = await opened(o);
      await o.run(app.quickConnect());
      expect(attempts(it).toSet(), {_stealth, _wg});
      expect(attempts(it).last, _wg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(it.service.blocked, {'amneziawg'});
    });

    check('everything fails: each is tried once, then said', (o, it) async {
      it.service
        ..blocked.addAll(['wireguard', 'amneziawg'])
        ..failures.addAll({
          _stealth: 'stealth_entries_failed',
          _wg: _timeout,
          _awg: _timeout,
        });
      final app = await opened(o);
      await o.run(app.quickConnect());
      expect(attempts(it).toSet(), {_stealth, _wg, _awg});
      expect(attempts(it).where((step) => step != _stealth), [_wg, _awg]);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _allFailed);
    });

    check('Stealth is refused: they are tried again', (o, it) async {
      it.service.blocked.addAll(['wireguard', 'amneziawg']);
      it.server.refusals['stealth'] = refusal(409, 'stealth_unavailable');
      final app = await opened(o);
      await o.run(app.quickConnect());
      expect(attempts(it), [_wg]);
      expect(app.vpnStatus, VpnStatus.connected);
    });
  });

  group('the API does not answer and the service cannot tell why,', () {
    for (final failure in [
      unanswered,
      const ApiException(
        statusCode: 503,
        errorCode: 'api_resolution_unavailable',
        localErrorCode: 'api_bootstrap_unavailable',
      ),
    ]) {
      for (final (network, expected) in [
        ('unknown', [_stealth]),
        ('online', [_stealth]),
        ('offline', <String>[]),
        ('captivePortal', <String>[]),
      ]) {
        check('${failure.errorCode}, $network: '
            '${expected.isEmpty ? 'nothing' : 'the kept entries'}', (
          o,
          it,
        ) async {
          final app = await opened(o);
          await until(() => it.service.records.containsKey('stealth_cache'));
          // Prepared too long ago to be used without asking.
          it.now = it.now.add(const Duration(minutes: 10));
          it.service
            ..network = network
            ..blocked.add('wireguard');
          refuseWireGuard(it, failure);
          it.server.refusals
            ..['attach amneziawg'] = failure
            ..['stealth'] = failure;
          await o.run(app.quickConnect());
          expect(attempts(it), expected);
          expect(
            app.vpnStatus,
            expected.isEmpty ? VpnStatus.blocked : VpnStatus.connected,
          );
        });
      }
    }
  });

  group('no answer for Stealth, the network unknown and nothing kept:', () {
    for (final request in ['stealth', 'register']) {
      check('$request, WireGuard, skipped on this network, connects', (
        o,
        it,
      ) async {
        // Nothing was prepared before the connection either.
        refuseWireGuard(it, unanswered);
        it.server.refusals['stealth'] = unanswered;
        final app = await opened(o);
        expect(it.service.records, isNot(contains('stealth_cache')));
        expect(it.service.records, isNot(contains('wireguard_profile')));
        it.now = it.now.add(const Duration(minutes: 10));
        it.server.refusals.clear();
        it.service
          ..network = 'unknown'
          ..blocked.addAll(['wireguard', 'amneziawg']);
        var asked = 0;
        it.server.onRequest = (name) {
          if (name == request && asked++ == 0) throw unanswered;
        };
        await o.run(app.quickConnect());
        expect(asked, greaterThan(0));
        expect(attempts(it), [_wg]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(it.service.blocked, {'amneziawg'});
      });
    }
  });

  group('no device yet, the registration ends with', () {
    for (final (answer, created) in [
      (refusal(500, 'server_error'), false),
      (refusal(503, 'node_unavailable'), false),
      (refusal(429, 'rate_limited'), true),
      (refusal(409, 'server_full'), true),
    ]) {
      check(
        '${_name(answer)}: ${created ? 'AmneziaWG' : 'nothing else'} '
        'registers it',
        enrolled: false,
        (o, it) async {
          it.server.refusals['register'] = answer;
          final app = await opened(o);
          await o.run(app.quickConnect());
          expect(it.events.contains('create amneziawg'), created);
          expect(attempts(it), [if (created) _awg]);
          expect(it.server.devicesOfAccount, hasLength(created ? 1 : 0));
        },
      );
    }
  });

  check('a revoked AmneziaWG key: it alone is renewed, then connects', (
    o,
    it,
  ) async {
    it.enrolled('dev_1', amneziaWg: true);
    it.service.failures[_wg] = _timeout;
    it.server.onRequest = (request) {
      if (request == 'attach amneziawg' &&
          it.service.amneziaWgIdentities == 0) {
        throw refusal(409, 'device_identity_revoked');
      }
    };
    final app = await opened(o);
    await o.run(app.quickConnect());
    expect(attempts(it), [_wg]);
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.deviceIdentityRevoked,
    );

    it.events.clear();
    await o.run(app.retryAfterIdentityReset());
    expect(it.service.amneziaWgIdentities, 1);
    expect(it.service.identities, 0);
    expect(it.binding, 'dev_1');
    expect(it.events, isNot(contains('register')));
    expect(attempts(it), [_awg]);
    expect(app.vpnStatus, VpnStatus.connected);
  });
}
