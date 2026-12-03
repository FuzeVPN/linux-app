// SPDX-License-Identifier: MPL-2.0
// Another account's protection whose owner has no active session left
// (audit F046): fuzevpnd lets any authorized account release it with a
// disconnect, and the interface offers exactly that, nothing more.
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/generated_catalogs.dart';

import 'support/audit_fixtures.dart' as audit;

const _ownerAway =
    'Le VPN est retenu par un autre compte de cet ordinateur, qui n’a plus de session active. « Déconnecter » le libère.';
const _otherAccount =
    'Le VPN est utilisé par un autre compte de cet ordinateur. Ce compte peut l’arrêter depuis sa session, ou un administrateur peut exécuter « sudo fuzevpn disconnect ».';

/// The protection fuzevpnd holds for another account, which both
/// protocols' statuses report.
class _Service {
  bool held = true;
  bool ownerAway = true;

  /// An older service does not report ownerAway.
  bool older = false;
  final disconnects = <String>[];

  NetworkProtectionStatus status() => NetworkProtectionStatus.fromMap({
    'active': held,
    'killSwitch': held,
    'phase': held ? 'prepared' : 'inactive',
    'ownedByAnotherUser': held,
    if (!older) 'ownerAway': held && ownerAway,
    'runtimeAbsent': false,
  });

  /// fuzevpnd releases another account's protection only while that
  /// account has no active session; otherwise it refuses before changing
  /// anything.
  void disconnect(String protocol) {
    disconnects.add(protocol);
    if (!held) return;
    if (older || !ownerAway) {
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    held = false;
  }
}

class _WireGuard extends audit.ProbeWireGuard {
  _WireGuard(this.service);

  final _Service service;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      service.status();

  @override
  Future<bool> isNetworkProtectionActive() async => service.held;

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    service.disconnect('wireguard');
  }
}

class _OpenVpn extends audit.ProbeOpenVpn {
  _OpenVpn(this.service);

  final _Service service;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      service.status();

  @override
  Future<bool> isNetworkProtectionActive() async => service.held;

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    service.disconnect('openvpn');
  }
}

void main() {
  late _Service service;
  late _WireGuard wireGuard;
  late _OpenVpn openVpn;

  AppController make() => AppController(
    api: audit.ProbeApi(),
    store: audit.ProbeStore(),
    window: audit.ProbeWindow(),
    wireguard: wireGuard,
    openVpn: openVpn,
  );

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    service = _Service();
    wireGuard = _WireGuard(service);
    openVpn = _OpenVpn(service);
  });
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  test('ownerAway is read from the status, false when an older service '
      'leaves it out', () {
    Map<String, Object?> held([Object? ownerAway]) => {
      'active': true,
      'killSwitch': true,
      'phase': 'prepared',
      'ownedByAnotherUser': true,
      'ownerAway': ?ownerAway,
    };
    expect(NetworkProtectionStatus.fromMap(held()).ownerAway, isFalse);
    expect(NetworkProtectionStatus.fromMap(held(true)).ownerAway, isTrue);
    expect(NetworkProtectionStatus.fromMap(held(false)).ownerAway, isFalse);
    expect(
      () => NetworkProtectionStatus.fromMap(held('yes')),
      throwsFormatException,
    );
  });

  test('the absent-owner text is translated in every catalog', () {
    expect(sourceCatalog[_ownerAway], _ownerAway);
    for (final language in AppLanguage.values.where(
      (value) => value != AppLanguage.system,
    )) {
      final catalog = translationCatalogs[language.storageValue]!;
      expect(catalog[_ownerAway]?.trim(), isNotEmpty, reason: language.name);
      expect(
        catalog[_ownerAway],
        isNot(catalog[_otherAccount]),
        reason: language.name,
      );
      expect(
        AppStrings.forLanguage(language).text(_ownerAway),
        catalog[_ownerAway],
      );
    }
  });

  testWidgets('a protection whose owner is away is released by this '
      'account’s Disconnect, on both protocols', (tester) async {
    final controller = make();
    await controller.initialize();
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.runtimeOwnerAway, isTrue);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.errorMessage, _ownerAway);
    expect(controller.canDisconnectVpn, isTrue);
    // Nothing else runs: connecting still needs it released first.
    await controller.quickConnect();
    expect(wireGuard.prepareCalls, 0);
    expect(wireGuard.connectCalls, 0);
    expect(service.disconnects, isEmpty);
    expect(controller.errorMessage, _ownerAway);

    await controller.disconnectVpn();
    // This window never recorded which protocol holds it.
    expect(wireGuard.disconnectCalls, 1);
    expect(openVpn.disconnectCalls, 1);
    expect(service.held, isFalse);
    expect(controller.runtimeOwnedByAnotherUser, isFalse);
    expect(controller.runtimeOwnerAway, isFalse);
    expect(controller.vpnStatus, VpnStatus.disconnected);
    expect(controller.errorMessage, isNull);
    expect(controller.requiresExplicitDisconnect, isFalse);
    controller.dispose();
  });

  testWidgets('while the owner still has a session, nothing is sent and '
      'only an administrator can release it', (tester) async {
    service.ownerAway = false;
    final controller = make();
    await controller.initialize();
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.runtimeOwnerAway, isFalse);
    expect(controller.errorMessage, _otherAccount);
    expect(controller.canDisconnectVpn, isFalse);

    await controller.disconnectVpn();
    expect(wireGuard.disconnectCalls, 0);
    expect(openVpn.disconnectCalls, 0);
    expect(service.held, isTrue);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.errorMessage, _otherAccount);
    controller.dispose();
  });

  testWidgets('an older service without ownerAway keeps the administrator '
      'remedy', (tester) async {
    service.older = true;
    final controller = make();
    await controller.initialize();
    expect(controller.runtimeOwnerAway, isFalse);
    expect(controller.canDisconnectVpn, isFalse);
    expect(controller.errorMessage, _otherAccount);
    await controller.disconnectVpn();
    expect(service.disconnects, isEmpty);
    controller.dispose();
  });

  testWidgets('the owner leaving is followed by the tunnel monitor', (
    tester,
  ) async {
    service.ownerAway = false;
    final controller = make();
    await controller.initialize();
    expect(controller.canDisconnectVpn, isFalse);

    service.ownerAway = true;
    await controller.checkTunnelHealthNow();
    expect(controller.runtimeOwnerAway, isTrue);
    expect(controller.canDisconnectVpn, isTrue);
    expect(controller.errorMessage, _ownerAway);
    controller.dispose();
  });

  test('an owner back in a session before the release keeps it, with '
      'the administrator remedy', () async {
    final controller = make();
    await controller.initialize();
    expect(controller.canDisconnectVpn, isTrue);

    // The owner opens a session again: fuzevpnd refuses the release.
    service.ownerAway = false;
    await controller.disconnectVpn();
    expect(service.held, isTrue);
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.runtimeOwnerAway, isFalse);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(controller.errorMessage, _otherAccount);
    expect(controller.canDisconnectVpn, isFalse);
    controller.dispose();
  });

  testWidgets('Windows ignores ownerAway', (tester) async {
    PlatformFeatures.debugLinuxOverride = false;
    final controller = make();
    await controller.initialize();
    expect(controller.runtimeOwnedByAnotherUser, isTrue);
    expect(controller.runtimeOwnerAway, isFalse);
    expect(controller.canDisconnectVpn, isFalse);
    await controller.disconnectVpn();
    expect(service.disconnects, isEmpty);
    controller.dispose();
  });
}
