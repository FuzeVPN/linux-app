// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';

import 'location_migration_test.dart' as fixture;

void main() {
  for (final draining in [true, false]) {
    final status = draining ? 'draining' : 'activating';
    test('migration $status localizes missing and renamed servers', () async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = false);
      const marker = StoredLocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        targetLocationId: 'frankfurt-02',
        userId: 'user-1',
      );
      final migration = LocationMigration.fromJson({
        'migration_id': marker.migrationId,
        'device_id': marker.deviceId,
        'source_location_id': 'frankfurt-01',
        'target_location_id': marker.targetLocationId,
        'status': status,
        'retry_after_seconds': 2,
      }, expectedDeviceId: marker.deviceId);
      final api = fixture.MigrationApi()
        ..pollResults = [migration, migration, migration];
      final app =
          AppController(
              api: api,
              store: fixture.MigrationStore(marker: marker),
              wireguard: fixture.MigrationWireGuard(),
              openVpn: fixture.MigrationOpenVpn(),
            )
            ..profile = fixture.testProfile
            ..currentDeviceId = marker.deviceId
            ..locations = const [];
      addTearDown(app.dispose);
      final english = AppStrings.forLanguage(AppLanguage.english);
      await app.resumeLocationMigration();
      expect(
        english.text(app.locationMigrationMessage!),
        'The server change is in progress.',
      );
      app.locations = [
        Location(
          id: draining
              ? migration.sourceLocationId
              : migration.targetLocationId,
          city: 'Frankfurt',
          countryCode: 'DE',
          displayName: 'Windows 2',
          supportedProtocols: {VpnProtocol.openVpn},
        ),
      ];
      await app.pollLocationMigrationNow();
      expect(
        english.text(app.locationMigrationMessage!),
        draining ? 'Removing access to Windows 2…' : 'Activating on Windows 2…',
      );
      const name = 'Paris\nWindows 1';
      app.locations = [
        Location(
          id: app.locations.single.id,
          city: 'Paris',
          countryCode: 'FR',
          displayName: name,
          supportedProtocols: {VpnProtocol.openVpn},
        ),
      ];
      await app.pollLocationMigrationNow();
      final progress = draining
          ? 'Removing access to $name…'
          : 'Activating on $name…';
      expect(english.text(app.locationMigrationMessage!), progress);
      app.locationMigrationError =
          'Le suivi du changement de serveur est en pause.';
      expect(
        app.localizeMigrationNotice(english.text),
        '$progress\nTracking of the server change is paused.',
      );
      expect(english.text('Annuler\nFermer'), 'Cancel\nClose');
      expect(
        english.text('Activation sur $name…\nRetrait de l’accès à Berlin…'),
        'Activating on $name…\nRemoving access to Berlin…',
      );
    });
  }
}
