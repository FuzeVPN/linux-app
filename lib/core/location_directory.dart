// SPDX-License-Identifier: MPL-2.0
import 'models.dart';
import 'platform_features.dart';

/// A country and its currently published locations, in catalogue order.
class CountryLocationGroup {
  CountryLocationGroup({
    required this.countryCode,
    required List<CityLocationGroup> cities,
    required List<Location> locations,
  }) : cities = List.unmodifiable(cities),
       locations = List.unmodifiable(locations);

  final String countryCode;
  final List<CityLocationGroup> cities;
  final List<Location> locations;
}

class CityLocationGroup {
  CityLocationGroup({required this.city, required List<Location> locations})
    : locations = List.unmodifiable(locations);

  final String city;
  final List<Location> locations;
}

/// Groups only the supplied catalogue. Grouping never restores an omitted node.
///
/// Countries and cities keep their first encountered order. Each group's server
/// order is retained so callers can supply their existing favourites ordering.
List<CountryLocationGroup> buildLocationDirectory(
  Iterable<Location> orderedLocations,
) {
  final countryLocations = <String, List<Location>>{};
  for (final location in orderedLocations) {
    final countryCode = location.countryCode.trim().toUpperCase();
    (countryLocations[countryCode] ??= []).add(location);
  }

  return List.unmodifiable(
    countryLocations.entries.map((country) {
      final cityLocations = <String, List<Location>>{};
      final cityLabels = <String, String>{};
      for (final location in country.value) {
        final trimmedCity = location.city.trim();
        final city = trimmedCity.isEmpty
            ? location.displayName.trim()
            : trimmedCity;
        final cityKey = city.toLowerCase();
        cityLabels.putIfAbsent(cityKey, () => city);
        (cityLocations[cityKey] ??= []).add(location);
      }
      return CountryLocationGroup(
        countryCode: country.key,
        cities: cityLocations.entries
            .map(
              (city) => CityLocationGroup(
                city: cityLabels[city.key]!,
                locations: city.value,
              ),
            )
            .toList(),
        locations: country.value,
      );
    }),
  );
}

/// Chooses a compatible published server without making a network request.
///
/// An existing compatible selection wins. Otherwise automatic mode prefers
/// WireGuard. On Linux, AmneziaWG is the only other automatic candidate.
/// Stealth requires a WireGuard profile at the same location.
/// Ties preserve the supplied order, without inferring performance.
///
/// The Stealth preference keeps the WireGuard locations listed in
/// [stealthLocationIds] (`GET /v1/me/stealth`, never `supported_protocols`),
/// or every WireGuard location while that list is not known (null).
/// [amneziaWgLocationIds] comes from the AmneziaWG capabilities of
/// `GET /v1/locations` and the engine's supported versions.
Location? preferredLocationForGroup(
  List<Location> orderedCandidates, {
  String? selectedLocationId,
  required VpnProtocolPreference protocolPreference,
  required bool openVpnRuntimeAvailable,
  Set<String>? stealthLocationIds,
  Set<String>? amneziaWgLocationIds,
}) {
  bool supportsPreference(Location location) => switch (protocolPreference) {
    VpnProtocolPreference.automatic when PlatformFeatures.isLinux =>
      location.supportedProtocols.contains(VpnProtocol.wireGuard) ||
          location.offersAmneziaWg(amneziaWgLocationIds),
    VpnProtocolPreference.automatic =>
      location.supportedProtocols.contains(VpnProtocol.wireGuard) ||
          (openVpnRuntimeAvailable &&
              location.supportedProtocols.contains(VpnProtocol.openVpn)),
    VpnProtocolPreference.wireGuard => location.supportedProtocols.contains(
      VpnProtocol.wireGuard,
    ),
    VpnProtocolPreference.openVpn =>
      openVpnRuntimeAvailable &&
          location.supportedProtocols.contains(VpnProtocol.openVpn),
    VpnProtocolPreference.stealth =>
      location.supportedProtocols.contains(VpnProtocol.wireGuard) &&
          (stealthLocationIds?.contains(location.id) ?? true),
    VpnProtocolPreference.amneziaWg => location.offersAmneziaWg(
      amneziaWgLocationIds,
    ),
  };

  if (selectedLocationId != null) {
    for (final location in orderedCandidates) {
      if (location.id == selectedLocationId && supportsPreference(location)) {
        return location;
      }
    }
  }
  if (protocolPreference == VpnProtocolPreference.automatic) {
    for (final location in orderedCandidates) {
      if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
        return location;
      }
    }
  }
  for (final location in orderedCandidates) {
    if (supportsPreference(location)) return location;
  }
  return null;
}
