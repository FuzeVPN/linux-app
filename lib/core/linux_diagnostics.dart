// SPDX-License-Identifier: MPL-2.0

/// What `fuzevpnd` tells about itself (`system.localDiagnostics`), in the
/// closed vocabulary of a diagnostic report.
///
/// Only what the service observed is said: a fact it does not give is left
/// out, never guessed. Versions, the distribution, the kernel, the name of
/// the interfaces and the transport of the tunnel have no field in a Linux
/// report, and one unknown field makes the API refuse it all.
///
/// `runtime` is read by the window alone and never leaves the computer.
Map<String, Object?> linuxDiagnosticSnapshot(
  Map<Object?, Object?> facts, {
  required DateTime now,
}) {
  final status = facts['status'];
  if (status is! Map) {
    throw const FormatException('Invalid service diagnostics.');
  }
  final protection = status['protection'] as Object?;
  final tunnel = status['tunnel'] as Object?;
  Object? held(String key) => protection is Map ? protection[key] : null;
  Object? through(String key) => tunnel is Map ? tunnel[key] : null;

  final otherUser = held('ownedByAnotherUser') == true;
  final protected = protection is Map;
  final killSwitch = held('killSwitch') == true;
  final connected = through('connected') == true;
  final reason = through('reason');
  final detoured = through('detoured') == true;
  final openVpn = through('protocol') == 'openvpn';
  final resolverPending = status['resolverPending'] == true;
  final restoring = status['releasePending'] == true || resolverPending;
  final starting =
      status['preparing'] == true || status['reconnecting'] == true;
  final cleaned =
      tunnel is! Map &&
      !protected &&
      !restoring &&
      status['stopped'] == true &&
      facts['firewallTablePresent'] == false;
  // What a failed attempt or a disconnection left in place. The protection of
  // a tunnel that was lost is not: it does its work.
  final leftBehind =
      restoring ||
      protected &&
          tunnel is! Map &&
          !starting &&
          status['connectionLost'] != true;

  final checks = <Map<String, Object?>>[];
  void check(String id, String result, [String? code]) =>
      checks.add({'id': id, 'result': result, 'code': ?code});

  // It answered, whatever it says.
  check('service_availability', 'passed');
  if (!protected) {
    check('kill_switch', 'skipped');
  } else if (killSwitch) {
    check('kill_switch', 'passed');
  } else if (held('enforced') == false) {
    check('kill_switch', 'failed', 'network_protection_failed');
  } else {
    check('kill_switch', 'skipped');
  }

  final snapshot = <String, Object?>{
    'owned_by_another_user': otherUser,
    if (protected) 'kill_switch_verified': killSwitch,
    if (protected) 'traffic_blocked': killSwitch && !connected,
  };
  final runtime = <String, Object?>{
    'presence': 'present',
    'owned_by_another_user': otherUser,
    'cleanup_eligible': !otherUser && leftBehind,
  };
  if (otherUser) {
    check('tunnel_connection', 'skipped');
    check('permissions', 'failed');
  } else {
    // Without a tunnel, only the window knows the method it would use.
    if (tunnel is Map) {
      runtime['protocol'] = openVpn
          ? 'openvpn'
          : through('transport') == 'amneziawg'
          // A report has no name for it, and WireGuard would be wrong.
          ? 'unknown'
          : 'wireguard';
    }
    check(
      'tunnel_connection',
      connected
          ? 'passed'
          : tunnel is Map || protected
          ? 'failed'
          : 'skipped',
    );
    if (connected || reason == 'interfaceLost') {
      check(
        'tunnel_configuration',
        connected || detoured ? 'passed' : 'failed',
      );
    }
    if (connected || detoured) {
      // Another program takes the traffic of a detoured tunnel.
      check('routing', connected ? 'passed' : 'failed');
    }
    if (reason == 'serverSilent' || connected && !openVpn) {
      check('handshake', connected ? 'passed' : 'failed');
    }
    if (resolverPending) {
      check('dns', 'failed');
    } else if (connected &&
        const {'file', 'resolved'}.contains(facts['dnsMode'])) {
      check('dns', 'passed');
    }
    check(
      'cleanup',
      leftBehind
          ? 'failed'
          : cleaned
          ? 'passed'
          : 'skipped',
    );

    snapshot['phase'] = connected
        ? 'completed'
        : switch (reason) {
            'connecting' => 'tunnel_start',
            'serverSilent' => 'handshake',
            'interfaceLost' => 'postconditions',
            _ when status['reconnecting'] == true => 'recovery',
            _ when status['preparing'] == true => 'tunnel_start',
            _ => 'unknown',
          };
    snapshot['recovery_state'] = status['reconnecting'] == true
        ? 'retrying'
        : status['connectionLost'] == true
        ? 'pending'
        : 'none';
    snapshot['cleanup_state'] = leftBehind
        ? 'pending'
        : cleaned
        ? 'completed'
        : 'not_requested';
    if (through('traffic') case {
      'received': final int received,
      'sent': final int sent,
    } when received >= 0 && sent >= 0) {
      snapshot['bytes_received'] = received;
      snapshot['bytes_sent'] = sent;
    }
    if (through('connectedSince') case final String since) {
      final age = switch (DateTime.tryParse(since)) {
        final start? => now.difference(start),
        null => null,
      };
      if (age != null && !age.isNegative && age <= const Duration(days: 7)) {
        snapshot['connection_duration_ms'] = age.inMilliseconds;
      }
    }
  }

  return {
    'runtime': runtime,
    'snapshot': snapshot,
    'checks': checks,
    'environment': ?_environment(facts['os']),
  };
}

/// The major version of the distribution, when it has one a report can hold.
Map<String, Object?>? _environment(Object? os) {
  final version = os is Map ? os['version_id'] : null;
  if (version is! String) return null;
  final major = int.tryParse(version.split('.').first);
  return major == null || major < 1 || major > 100 ? null : {'os_major': major};
}
