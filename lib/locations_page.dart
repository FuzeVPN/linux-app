// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _LocationsPage extends StatefulWidget {
  const _LocationsPage({
    super.key,
    required this.controller,
    required this.searchRequest,
  });

  final AppController controller;
  final int searchRequest;

  @override
  State<_LocationsPage> createState() => _LocationsPageState();
}

/// One list filter at a time; a server can still match several of them.
enum _LocationFilter { all, favorites, p2p }

/// Keep ordering and search data for the current page only. The controller's
/// collections can change in place. Protocols, selection and translated names
/// are checked separately, as they can change without a new catalogue.
class _LocationCatalogue {
  _LocationCatalogue(AppController controller)
    : _published = List.of(controller.locations),
      _favorites = Set.of(controller.favoriteLocationIds),
      _recent = List.of(controller.recentLocationIds),
      ordered = controller.orderedLocations;

  final List<Location> _published;
  final Set<String> _favorites;
  final List<String> _recent;
  final List<Location> ordered;
  late final countries = buildLocationDirectory(ordered);
  late final favoriteCount = ordered.where(_isFavorite).length;
  late final p2pCount = ordered.where((item) => item.p2pAllowed).length;

  bool isCurrent(AppController controller) =>
      listEquals(_published, controller.locations) &&
      setEquals(_favorites, controller.favoriteLocationIds) &&
      listEquals(_recent, controller.recentLocationIds);

  CountryLocationGroup? country(String? code) => code == null
      ? null
      : countries.where((group) => group.countryCode == code).firstOrNull;

  bool _isFavorite(Location item) => _favorites.contains(item.id);

  // Only fold fields of servers actually searched. A country name depends on
  // the current language, so share its match only within one search.
  final _terms = <Location, (String, String, String)>{};

  List<Location> search(
    _LocationFilter filter,
    String query,
    AppStrings strings,
  ) {
    final countryMatches = <String, bool>{};
    bool matches(Location item) {
      final included = switch (filter) {
        _LocationFilter.all => true,
        _LocationFilter.favorites => _isFavorite(item),
        _LocationFilter.p2p => item.p2pAllowed,
      };
      if (!included || query.isEmpty) return included;
      final (id, name, city) = _terms[item] ??= (
        foldAccents(item.id),
        foldAccents(item.displayName),
        foldAccents(item.city),
      );
      final code = item.countryCode;
      return id.contains(query) ||
          name.contains(query) ||
          city.contains(query) ||
          (countryMatches[code] ??= strings.countryMatches(code, query));
    }

    return ordered.where(matches).toList(growable: false);
  }
}

class _LocationsPageState extends State<_LocationsPage> {
  final _searchController = TextEditingController();
  final _searchFocus = FocusNode();
  final _scrollController = ScrollController();
  String _query = '';
  _LocationFilter _filter = _LocationFilter.all;
  String? _countryCode;
  String? _city;
  late _LocationCatalogue _catalogue;

  @override
  void initState() {
    super.initState();
    _catalogue = _LocationCatalogue(widget.controller);
    // FocusNode defers this until the field is mounted, including after a
    // pending catalogue load. Normal navigation keeps its usual tab order.
    if (widget.searchRequest > 0) _searchFocus.requestFocus();
  }

  @override
  void didUpdateWidget(covariant _LocationsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.searchRequest != oldWidget.searchRequest) {
      _searchFocus.requestFocus();
    }
    if (widget.controller == oldWidget.controller &&
        _catalogue.isCurrent(widget.controller)) {
      return;
    }
    _catalogue = _LocationCatalogue(widget.controller);
    // A refreshed catalogue may remove the last available server in a city
    // or country. Return to the closest remaining level, never a stale row.
    final country = _catalogue.country(_countryCode);
    if (country == null) {
      _countryCode = null;
      _city = null;
    } else if (!country.cities.any((group) => _cityKey(group) == _city)) {
      _city = null;
    }
  }

  @override
  void dispose() {
    _searchFocus.dispose();
    _searchController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  String _cityKey(CityLocationGroup city) => city.city.toLowerCase();

  void _navigate({String? countryCode, String? city}) {
    setState(() {
      _countryCode = countryCode;
      _city = city;
    });
    _scrollToTop();
  }

  void _scrollToTop() {
    if (_scrollController.hasClients) _scrollController.jumpTo(0);
  }

  Future<void> _toggleFavorite(Location location) async {
    final saved = await widget.controller.toggleFavoriteLocation(location);
    if (!mounted || saved) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          context.tr(
            'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
          ),
        ),
      ),
    );
  }

  VoidCallback? _select(Location? location) {
    if (location == null || widget.controller.isConnectionBusy) return null;
    return () {
      // The catalogue can change after the last frame, before pointer-up or
      // keyboard activation. Recheck only the server the user saw.
      final controller = widget.controller;
      final current = controller.locations
          .where((item) => item.id == location.id)
          .firstOrNull;
      final candidateFor = _candidateResolver();
      if (current == null || candidateFor([current]) == null) return;
      unawaited(_requestLocationChange(context, controller, current));
    };
  }

  Widget _server(
    Location location,
    Location? candidate, {
    String? cityTitle,
    Key? key,
  }) {
    final controller = widget.controller;
    return _LocationRow(
      key: key ?? ValueKey('location-server-${location.id}'),
      location: location,
      title: cityTitle,
      unavailableReason: candidate == null
          ? context.tr('Aucun serveur compatible avec le protocole choisi.')
          : null,
      selected: location.id == controller.selectedLocation?.id,
      favorite: controller.isFavoriteLocation(location),
      recent: controller.isRecentLocation(location),
      onTap: _select(candidate),
      onToggleFavorite: () => _toggleFavorite(location),
    );
  }

  Widget _group({
    required String keySuffix,
    required String name,
    required String countryCode,
    required Location? candidate,
    required String count,
    required String openLabel,
    required String openTooltip,
    required VoidCallback onOpen,
  }) {
    final selected =
        candidate != null &&
        candidate.id == widget.controller.selectedLocation?.id;
    return _LocationGroupRow(
      selectionKey: ValueKey('location-select-$keySuffix'),
      expansionKey: ValueKey('location-open-$keySuffix'),
      candidateId: candidate?.id,
      countryCode: countryCode,
      name: name,
      count: count,
      candidateLabel: candidate == null
          ? context.tr('Aucun serveur compatible avec le protocole choisi.')
          : context
                .tr(selected ? 'Sélectionné : {server}' : 'Choisir : {server}')
                .replaceAll('{server}', candidate.displayName),
      selected: selected,
      p2pAllowed: candidate?.p2pAllowed ?? false,
      onSelect: _select(candidate),
      selectionLabel: context
          .tr('Sélectionner {name}')
          .replaceAll('{name}', name),
      openLabel: context.tr(openLabel),
      openTooltip: openTooltip,
      onOpen: onOpen,
    );
  }

  Location? Function(List<Location>) _candidateResolver() {
    final controller = widget.controller;
    // One compatibility snapshot for the whole list. Computing either set
    // for every server would make a flat search quadratic.
    final preference = controller.protocolPreference;
    final stealthIds = preference == VpnProtocolPreference.stealth
        ? controller.stealthLocationIds
        : null;
    final amneziaIds =
        preference == VpnProtocolPreference.amneziaWg ||
            (PlatformFeatures.isLinux &&
                preference == VpnProtocolPreference.automatic)
        ? controller.amneziaWgLocationIds
        : null;
    return (group) => preferredLocationForGroup(
      group,
      selectedLocationId: controller.selectedLocation?.id,
      protocolPreference: preference,
      openVpnRuntimeAvailable: controller.openVpnRuntimeAvailable,
      stealthLocationIds: stealthIds,
      amneziaWgLocationIds: amneziaIds,
    );
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final strings = AppLocalizations.of(context).strings;
    final candidateFor = _candidateResolver();
    Widget serverRow(Location location) =>
        _server(location, candidateFor([location]));
    final query = foldAccents(_query.trim());
    final searching = query.isNotEmpty;
    final filtering = searching || _filter != _LocationFilter.all;
    final country = filtering ? null : _catalogue.country(_countryCode);
    final city = country?.cities
        .where((group) => _cityKey(group) == _city)
        .firstOrNull;
    final servers = filtering
        ? _catalogue.search(_filter, query, strings)
        : city?.locations;
    // A flat search needs neither sort. Browsing uses only the visible level.
    late final countries = strings.sortedByName(
      _catalogue.countries,
      (group) => strings.countryName(group.countryCode),
    );
    late final cities = strings.sortedByName(
      country?.cities ?? const <CityLocationGroup>[],
      (group) => group.city,
    );
    final rowCount =
        servers?.length ?? (country == null ? countries.length : cities.length);
    Widget rowAt(BuildContext context, int index) {
      if (servers != null) return serverRow(servers[index]);
      if (country != null) {
        final group = cities[index];
        final keySuffix = 'city-${country.countryCode}-${_cityKey(group)}';
        if (group.locations.length == 1) {
          final location = group.locations.single;
          return KeyedSubtree(
            key: ValueKey(location.id),
            child: _server(
              location,
              candidateFor(group.locations),
              cityTitle: group.city,
              key: ValueKey('location-select-$keySuffix'),
            ),
          );
        }
        return _group(
          keySuffix: keySuffix,
          name: group.city,
          countryCode: country.countryCode,
          candidate: candidateFor(group.locations),
          count: AppLocalizations.of(
            context,
          ).strings.serverCount(group.locations.length),
          openLabel: 'Serveurs',
          openTooltip: context
              .tr('Serveurs à {name}')
              .replaceAll('{name}', group.city),
          onOpen: () => _navigate(
            countryCode: country.countryCode,
            city: _cityKey(group),
          ),
        );
      }
      final group = countries[index];
      final name = _countryName(context, group.countryCode);
      return _group(
        keySuffix: 'country-${group.countryCode}',
        name: name,
        countryCode: group.countryCode,
        candidate: candidateFor(group.locations),
        count:
            '${AppLocalizations.of(context).strings.cityCount(group.cities.length)} · ${AppLocalizations.of(context).strings.serverCount(group.locations.length)}',
        openLabel: 'Villes',
        openTooltip: context.tr('Villes de {name}').replaceAll('{name}', name),
        onOpen: () => _navigate(countryCode: group.countryCode),
      );
    }

    final visibleLocations =
        servers ?? country?.locations ?? _catalogue.ordered;
    // The title names what the list shows: the chosen filter (a search with
    // Tous covers every country) or the current level of the country > city >
    // server directory.
    final listTitle = _filter == _LocationFilter.favorites
        ? context.tr('Favoris')
        : _filter == _LocationFilter.p2p
        ? 'P2P'
        : searching
        ? context.tr('Tous les pays')
        : city != null
        ? context.tr('Serveurs à {name}').replaceAll('{name}', city.city)
        : country != null
        ? context.tr('Villes')
        : context.tr('Tous les pays');
    // An empty filter is not a failed search: nothing else to type.
    final (emptyIcon, emptyTitle, emptyMessage) = switch (_filter) {
      _LocationFilter.favorites when !searching => (
        Icons.star_outline,
        'Aucun favori',
        'Cliquez sur l’étoile d’un serveur pour l’ajouter à vos favoris.',
      ),
      _LocationFilter.p2p when !searching => (
        Icons.swap_vert,
        'Aucun serveur P2P',
        'Aucun serveur n’autorise le P2P pour le moment. Vous pouvez choisir un autre serveur.',
      ),
      _ => (
        Icons.search_off_outlined,
        'Aucun emplacement trouvé',
        'Essayez une autre ville, un autre pays ou un autre nom de serveur.',
      ),
    };
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return _buildList(
      rowCount: controller.isLoadingLocations || !controller.apiReachable
          ? 0
          : rowCount,
      rowAt: rowAt,
      title: 'Emplacements',
      subtitle: controller.isLocationMigrationActive
          ? (controller.localizeMigrationNotice(context.tr) ??
                context.tr('Changement de serveur en cours…'))
          : controller.vpnStatus == VpnStatus.connected
          ? context.tr(
              'Changer d’emplacement interrompra le VPN pendant la reconnexion.',
            )
          : context.tr(
              'Choisissez un emplacement pour votre prochaine connexion.',
            ),
      action: IconButton(
        tooltip: context.tr('Actualiser les emplacements'),
        onPressed: controller.isLoadingLocations
            ? null
            : () {
                unawaited(controller.refreshLocations());
                // The page lists what Stealth reaches from another answer.
                unawaited(controller.refreshStealthAvailability());
              },
        icon: const Icon(Icons.refresh),
      ),
      child: controller.isLoadingLocations
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(72),
                // Its own layer: each turn of the indicator would otherwise
                // draw the whole page again.
                child: RepaintBoundary(child: CircularProgressIndicator()),
              ),
            )
          : !controller.apiReachable &&
                controller.apiReachability == ApiReachability.offline
          ? _NoticeCard(
              icon: Icons.wifi_off_outlined,
              title: 'Hors ligne',
              message:
                  'Cet ordinateur n’est pas connecté à Internet. Les emplacements se chargeront au retour de la connexion.',
              actionLabel: 'Réessayer',
              onAction: controller.refreshLocations,
            )
          : !controller.apiReachable
          ? _NoticeCard(
              icon: Icons.cloud_off_outlined,
              title: 'Service indisponible',
              message:
                  'La liste des emplacements ne peut pas être chargée pour le moment.',
              actionLabel: 'Réessayer',
              onAction: controller.refreshLocations,
            )
          : controller.locations.isEmpty
          ? const _NoticeCard(
              icon: Icons.public_off_outlined,
              title: 'Aucun emplacement disponible',
              message:
                  'Revenez dans quelques instants ou contactez l’assistance.',
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: scheme.surface,
                    border: Border.all(color: scheme.outlineVariant),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Builder(
                    builder: (context) {
                      final search = TextField(
                        key: const ValueKey('location-search'),
                        controller: _searchController,
                        focusNode: _searchFocus,
                        onChanged: (value) {
                          setState(() => _query = value);
                          _scrollToTop();
                        },
                        decoration: InputDecoration(
                          labelText: context.tr('Rechercher un emplacement'),
                          hintText: context.tr('Ville, pays ou serveur'),
                          prefixIcon: const Icon(Icons.search),
                          suffixIcon: _query.isEmpty
                              ? null
                              : IconButton(
                                  tooltip: context.tr('Effacer la recherche'),
                                  onPressed: () {
                                    _searchController.clear();
                                    setState(() => _query = '');
                                    _scrollToTop();
                                  },
                                  icon: const Icon(Icons.close),
                                ),
                        ),
                      );
                      final gold = AppTheme.premiumFor(context);
                      final ordered = _catalogue.ordered;
                      final favoriteCount = _catalogue.favoriteCount;
                      final p2pCount = _catalogue.p2pCount;
                      final filters =
                          _SettingsSegmentedControl<_LocationFilter>(
                            segments: [
                              ButtonSegment(
                                value: _LocationFilter.all,
                                icon: const Icon(Icons.public, size: 18),
                                label: Text(
                                  '${context.tr('Tous')} · ${ordered.length}',
                                  key: const ValueKey('location-filter-all'),
                                ),
                              ),
                              ButtonSegment(
                                value: _LocationFilter.favorites,
                                icon: const Icon(Icons.star_outline, size: 18),
                                label: Text(
                                  '${context.tr('Favoris')} · $favoriteCount',
                                  key: const ValueKey(
                                    'location-filter-favorites',
                                  ),
                                ),
                              ),
                              ButtonSegment(
                                value: _LocationFilter.p2p,
                                tooltip: context.tr('P2P autorisé'),
                                icon: Icon(
                                  Icons.swap_vert,
                                  size: 18,
                                  color: gold,
                                ),
                                label: Text(
                                  'P2P · $p2pCount',
                                  key: const ValueKey('location-filter-p2p'),
                                ),
                              ),
                            ],
                            selected: {_filter},
                            showSelectedIcon: true,
                            onSelectionChanged: (selection) {
                              setState(() {
                                _filter = selection.single;
                                // A filter lists servers of every country, so
                                // returning to Tous starts from all countries.
                                _countryCode = null;
                                _city = null;
                              });
                              _scrollToTop();
                            },
                          );
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [search, const SizedBox(height: 12), filters],
                      );
                    },
                  ),
                ),
                const SizedBox(height: 24),
                if (!filtering && country != null) ...[
                  Wrap(
                    spacing: 4,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      TextButton.icon(
                        key: const ValueKey('location-back-countries'),
                        onPressed: () => _navigate(),
                        icon: const Icon(Icons.arrow_back, size: 18),
                        label: Text(context.tr('Tous les pays')),
                      ),
                      if (city != null)
                        TextButton(
                          key: const ValueKey('location-back-cities'),
                          onPressed: () =>
                              _navigate(countryCode: country.countryCode),
                          child: Text(
                            _countryName(context, country.countryCode),
                          ),
                        ),
                      Text(
                        city?.city ??
                            _countryName(context, country.countryCode),
                        style: Theme.of(context).textTheme.titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                ],
                Padding(
                  padding: const EdgeInsetsDirectional.only(start: 4, end: 4),
                  child: Wrap(
                    spacing: 16,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        listTitle,
                        key: const ValueKey('location-list-title'),
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      Text(
                        AppLocalizations.of(
                          context,
                        ).strings.serverCount(visibleLocations.length),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 12),
                if (rowCount == 0)
                  _NoticeCard(
                    icon: emptyIcon,
                    title: emptyTitle,
                    message: emptyMessage,
                    actionLabel: _filter == _LocationFilter.all ? null : 'Tous',
                    onAction: _filter == _LocationFilter.all
                        ? null
                        : () {
                            setState(() => _filter = _LocationFilter.all);
                            _scrollToTop();
                          },
                  ),
              ],
            ),
    );
  }

  // Keep the heading, filters and list in one viewport. A shrink-wrapped
  // ListView inside a scroll view lays out even off-screen rows.
  Widget _buildList({
    required int rowCount,
    required IndexedWidgetBuilder rowAt,
    required String title,
    required String subtitle,
    required Widget action,
    required Widget child,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final heading = _PageHeading(
      title: title,
      subtitle: subtitle,
      action: action,
    );
    final showList = rowCount > 0;
    return SafeArea(
      child: LayoutBuilder(
        builder: (context, constraints) {
          final gap = constraints.maxWidth >= 760 ? 24.0 : 16.0;
          final inset = math.max(gap, (constraints.maxWidth - 1040) / 2);
          return CustomScrollView(
            controller: _scrollController,
            key: const ValueKey('location-scroll'),
            slivers: [
              SliverPadding(
                padding: EdgeInsets.fromLTRB(
                  inset,
                  gap,
                  inset,
                  showList ? 0 : gap,
                ),
                sliver: SliverToBoxAdapter(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [heading, const SizedBox(height: 20), child],
                  ),
                ),
              ),
              if (showList)
                SliverPadding(
                  padding: EdgeInsets.fromLTRB(inset, 0, inset, gap),
                  sliver: DecoratedSliver(
                    decoration: BoxDecoration(
                      color: scheme.surface,
                      border: Border.all(color: scheme.outlineVariant),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    sliver: SliverPadding(
                      padding: const EdgeInsets.all(1),
                      sliver: SliverList.separated(
                        itemCount: rowCount,
                        separatorBuilder: (_, _) => const Divider(height: 1),
                        itemBuilder: (context, index) {
                          // Every row is off while a choice is being saved.
                          final row = _KeepsFocusWhileDisabled(
                            child: rowAt(context, index),
                          );
                          if (index != 0 && index != rowCount - 1) return row;
                          const radius = Radius.circular(9);
                          return ClipRRect(
                            borderRadius: BorderRadius.vertical(
                              top: index == 0 ? radius : Radius.zero,
                              bottom: index == rowCount - 1
                                  ? radius
                                  : Radius.zero,
                            ),
                            child: row,
                          );
                        },
                      ),
                    ),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}

/// Two independent controls: selecting never drills down, opening never
/// changes the selected server or starts a VPN operation.
class _LocationGroupRow extends StatelessWidget {
  const _LocationGroupRow({
    required this.selectionKey,
    required this.expansionKey,
    required this.candidateId,
    required this.countryCode,
    required this.name,
    required this.count,
    required this.candidateLabel,
    required this.selected,
    required this.p2pAllowed,
    required this.onSelect,
    required this.selectionLabel,
    required this.openLabel,
    required this.openTooltip,
    required this.onOpen,
  });

  final Key selectionKey;
  final Key expansionKey;
  final String? candidateId;
  final String countryCode;
  final String name;
  final String count;
  final String candidateLabel;
  final bool selected;

  /// Whether the server this row selects allows P2P traffic.
  final bool p2pAllowed;
  final VoidCallback? onSelect;
  final String selectionLabel;
  final String openLabel;
  final String openTooltip;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxWidth < 600 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        final countLabel = Text(
          count,
          style: theme.textTheme.bodySmall?.copyWith(
            color: scheme.onSurfaceVariant,
          ),
        );
        // The badge follows the last word when a long name wraps.
        final nameLabel = Text.rich(
          TextSpan(
            text: name,
            children: [
              if (p2pAllowed)
                const WidgetSpan(
                  alignment: PlaceholderAlignment.middle,
                  child: Padding(
                    padding: EdgeInsetsDirectional.only(start: 8),
                    child: _P2pBadge(),
                  ),
                ),
            ],
          ),
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        );
        return IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Expanded(
                child: Semantics(
                  // A replacement server must receive a fresh gesture. Keep
                  // the independent expansion button mounted when it changes.
                  key: ValueKey(candidateId),
                  button: true,
                  enabled: onSelect != null,
                  selected: selected,
                  label:
                      '$selectionLabel, $candidateLabel${p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}, $count',
                  onTap: onSelect,
                  excludeSemantics: true,
                  child: Material(
                    color: selected
                        ? scheme.primaryContainer
                        : Colors.transparent,
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        border: BorderDirectional(
                          start: BorderSide(
                            color: selected
                                ? AppTheme.signal
                                : Colors.transparent,
                            width: 3,
                          ),
                        ),
                      ),
                      child: InkWell(
                        key: selectionKey,
                        onTap: onSelect,
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 16,
                          ),
                          child: Row(
                            children: [
                              _CountryFlag(
                                countryCode: countryCode,
                                width: 36,
                                height: 24,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  mainAxisAlignment: MainAxisAlignment.center,
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    if (compact) ...[
                                      nameLabel,
                                      const SizedBox(height: 4),
                                      countLabel,
                                    ] else
                                      Row(
                                        children: [
                                          Expanded(child: nameLabel),
                                          const SizedBox(width: 12),
                                          Flexible(child: countLabel),
                                        ],
                                      ),
                                    const SizedBox(height: 8),
                                    Text(
                                      candidateLabel,
                                      style: theme.textTheme.bodySmall
                                          ?.copyWith(
                                            color: scheme.onSurfaceVariant,
                                          ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 8),
                              // The slot stays reserved so the count column
                              // lines up on selected and unselected rows.
                              if (selected)
                                Icon(
                                  Icons.check_circle,
                                  size: 20,
                                  color: scheme.onPrimaryContainer,
                                )
                              else
                                const SizedBox(width: 20),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              VerticalDivider(
                width: 1,
                thickness: 1,
                color: scheme.outlineVariant,
              ),
              if (compact)
                Padding(
                  padding: const EdgeInsets.all(8),
                  child: IconButton(
                    key: expansionKey,
                    tooltip: openTooltip,
                    onPressed: onOpen,
                    icon: const Icon(Icons.chevron_right, size: 20),
                  ),
                )
              else
                SizedBox(
                  width: 124,
                  child: Tooltip(
                    message: openTooltip,
                    child: TextButton(
                      key: expansionKey,
                      onPressed: onOpen,
                      style: TextButton.styleFrom(
                        minimumSize: const Size(48, 56),
                        padding: const EdgeInsets.all(12),
                        shape: const RoundedRectangleBorder(),
                      ),
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          Flexible(
                            child: Text(openLabel, textAlign: TextAlign.center),
                          ),
                          const SizedBox(width: 4),
                          const Icon(Icons.chevron_right, size: 20),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}
