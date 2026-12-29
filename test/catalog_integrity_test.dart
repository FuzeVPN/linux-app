// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/generated_catalogs.dart';
import 'package:fuzevpn_linux/l10n/text_folding.dart';

void main() {
  test(
    'the 70 complete compiled catalogs match their editable JSON sources',
    () {
      final protectedTerms = File(
        'tool/l10n/protected_terms.txt',
      ).readAsLinesSync();
      expect(protectedTerms, containsAll(['AmneziaWG', 'Linux', 'Stealth']));
      expect(translationCatalogs, hasLength(70));
      expect(AppStrings.supportedLocales, hasLength(70));
      expect(
        sourceCatalog,
        jsonDecode(File('lib/l10n/catalogs/source.json').readAsStringSync()),
      );
      for (final language in AppLanguage.values.where(
        (l) => l != AppLanguage.system,
      )) {
        final code = language.storageValue;
        final catalog = translationCatalogs[code]!;
        expect(AppStrings.hasCompleteCatalog(language), isTrue, reason: code);
        expect(catalog.keys.toSet(), sourceCatalog.keys.toSet(), reason: code);
        expect(
          catalog,
          jsonDecode(File('lib/l10n/catalogs/$code.json').readAsStringSync()),
          reason: code,
        );
        for (final entry in catalog.entries) {
          expect(entry.value.trim(), isNotEmpty, reason: '$code: ${entry.key}');
          expect(
            entry.value,
            isNot(contains('\uFFFD')),
            reason: '$code: ${entry.key}',
          );
          expect(
            _parameters(entry.value),
            _parameters(sourceCatalog[entry.key]!),
            reason: '$code: ${entry.key}',
          );
          final original = sourceCatalog[entry.key]!;
          for (final term in protectedTerms) {
            if (entry.value.contains(term) != original.contains(term)) {
              fail('Changed protected term $term in $code: ${entry.key}');
            }
          }
          if (code != 'fr' && original.length > 45) {
            expect(
              entry.value,
              isNot(original),
              reason: 'Untranslated sentence: $code: ${entry.key}',
            );
          }
          if (!entry.key.startsWith('@country:')) {
            expect(
              AppStrings.forLanguage(language).text(entry.key),
              entry.value,
              reason: '$code: ${entry.key}',
            );
          }
        }
        // A nonempty catalog is insufficient: unrelated failures must not all
        // collapse into a generic error which hides the cause or user action.
        final longSourcesByTarget = <String, Set<String>>{};
        for (final entry in catalog.entries) {
          if (sourceCatalog[entry.key]!.length > 60) {
            longSourcesByTarget
                .putIfAbsent(entry.value, () => <String>{})
                .add(sourceCatalog[entry.key]!);
          }
        }
        for (final entry in longSourcesByTarget.entries) {
          expect(
            entry.value.length,
            lessThan(3),
            reason: '$code: different messages collapsed into ${entry.key}',
          );
        }
        final countryNames = catalog.entries
            .where((entry) => entry.key.startsWith('@country:'))
            .map((entry) => entry.value)
            .toSet();
        for (final entry in catalog.entries.where(
          (entry) => !entry.key.startsWith('@country:'),
        )) {
          expect(
            countryNames,
            isNot(contains(entry.value)),
            reason: '$code: country name shifted into UI text ${entry.key}',
          );
        }
      }
    },
  );

  test('every command to copy is protected from the translations', () {
    final terms = File('tool/l10n/protected_terms.txt').readAsLinesSync();
    final source =
        jsonDecode(File('lib/l10n/catalogs/source.json').readAsStringSync())
            as Map<String, dynamic>;
    final commands = {
      for (final text in source.values)
        for (final quoted in RegExp(
          r'«\s*((?:sudo|fuzevpn)\s[^»]*?)\s*»',
        ).allMatches(text as String))
          quoted[1]!,
    };
    expect(commands, isNotEmpty);
    expect(terms, containsAll(commands));
  });

  test(
    'every persisted language round trips and has a native name and flag',
    () {
      for (final language in AppLanguage.values) {
        expect(AppLanguageLocale.fromStorage(language.storageValue), language);
        expect(language.nativeName, isNotEmpty);
        if (language != AppLanguage.system) {
          expect(AppLanguageLocale.fromLocale(language.locale), language);
          expect(language.flagCountryCode, matches(RegExp(r'^[A-Z]{2}$')));
        }
      }
      expect(
        AppLanguageLocale.fromStorage('pt-BR'),
        AppLanguage.brazilianPortuguese,
      );
      expect(AppLanguageLocale.fromStorage('no'), AppLanguage.norwegian);
      expect(AppLanguageLocale.fromStorage('tl'), AppLanguage.filipino);
      expect(AppLanguageLocale.fromStorage('unknown'), AppLanguage.system);
    },
  );

  test(
    'Chinese script takes precedence over region; system regions resolve correctly',
    () {
      for (final region in ['TW', 'HK', 'MO']) {
        expect(
          AppLanguageLocale.fromLocale(Locale('zh', region)),
          AppLanguage.traditionalChinese,
        );
      }
      for (final region in ['CN', 'SG']) {
        expect(
          AppLanguageLocale.fromLocale(Locale('zh', region)),
          AppLanguage.simplifiedChinese,
        );
      }
      expect(
        AppLanguageLocale.fromLocale(
          const Locale.fromSubtags(
            languageCode: 'zh',
            scriptCode: 'Hans',
            countryCode: 'TW',
          ),
        ),
        AppLanguage.simplifiedChinese,
      );
      expect(
        AppLanguageLocale.fromLocale(
          const Locale.fromSubtags(
            languageCode: 'zh',
            scriptCode: 'Hant',
            countryCode: 'CN',
          ),
        ),
        AppLanguage.traditionalChinese,
      );
      expect(
        AppStrings.resolveLocale(const Locale('zh', 'HK')),
        const Locale.fromSubtags(languageCode: 'zh', scriptCode: 'Hant'),
      );
      expect(AppStrings.resolveLocale(null), const Locale('fr'));
    },
  );

  test('Arabic Persian Urdu Hebrew and Pashto use right to left layout', () {
    expect(AppLanguage.values.where((l) => l.isRightToLeft).toSet(), {
      AppLanguage.arabic,
      AppLanguage.persian,
      AppLanguage.urdu,
      AppLanguage.hebrew,
      AppLanguage.pashto,
    });
  });

  test(
    'dynamic controller messages preserve substitutions and follow language changes',
    () {
      for (final language in AppLanguage.values) {
        final strings = AppStrings.forLanguage(language);
        for (final location in ['Frankfurt 1', '東京 {server}']) {
          expect(
            strings.text('Retrait de l’accès à $location…'),
            strings
                .text('Retrait de l’accès à {location}…')
                .replaceAll('{location}', location),
          );
          expect(
            strings.text('Activation sur $location…'),
            strings
                .text('Activation sur {location}…')
                .replaceAll('{location}', location),
          );
        }
        expect(
          strings.text('Réessayez dans 42 secondes.'),
          strings.retryAfter(42),
        );
        expect(strings.text('An unknown message'), 'An unknown message');
      }
    },
  );

  test('each language names the kill switch as its setting does', () {
    // The other languages keep the English name. Patterns allow declensions.
    final names = {
      'ar': r'مفتاح الإيقاف',
      'bg': r'аварийно(то)? прекъсване',
      'et': r'hädaseiskami',
      'fa': r'کلید قطع اضطراری',
      'he': r'מתג ה?ניתוק',
      'ja': r'キルスイッチ',
      'kn': r'ಕಿಲ್ ಸ್ವಿಚ್',
      'lo': r'ສະວິດຕັດການເຊື່ອມຕໍ່',
      'lt': r'apsaugos jungikl',
      'ml': r'കിൽ സ്വിച്ച',
      'ru': r'аварийн\S+ выключател',
      'sk': r'núdzov\S+ odpoj',
      'uk': r'аварійн\S+ вимикач',
      'zh_Hant': r'終止開關',
    };
    final naming = sourceCatalog.entries
        .where((entry) => entry.value.toLowerCase().contains('kill switch'))
        .map((entry) => entry.key)
        .toSet();
    expect(naming, contains('Kill switch'));
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      final name = RegExp(names[code] ?? 'kill switch');
      for (final key in naming) {
        expect(
          catalog[key]!.toLowerCase(),
          matches(name),
          reason: '$code: $key',
        );
      }
    }
  });

  test('translations hold no stray symbol and keep the ellipsis', () {
    final symbols = RegExp(r'\p{S}', unicode: true);
    Set<String> symbolsOf(String text) =>
        symbols.allMatches(text).map((match) => match.group(0)!).toSet();
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      for (final entry in catalog.entries) {
        final original = sourceCatalog[entry.key]!;
        expect(
          symbolsOf(entry.value).difference(symbolsOf(original)),
          isEmpty,
          reason: '$code: ${entry.key}',
        );
        expect(
          entry.value.contains('…'),
          original.contains('…'),
          reason: '$code: ${entry.key}',
        );
      }
    }
  });

  test('country names are not left in English by mistake', () {
    // Names these languages share with English, most of them as in the CLDR.
    final same = {
      'ha':
          'AO AW BD BF BI BQ BS BY CL CZ FJ GA GU GY HK HT IM IR JO JP KE KI '
          'ML MO MT MW NR NU OM PA PK PT PW SC SD SM SR SZ TG TJ TL TO TW WS',
      'mg':
          'AD AF AI AL AM AO BH BJ BN BO BS BZ CI CW EE ER ET GA GG GH GM GU '
          'GY HK HT IR JE KE KI KZ LK LR LS LY ME ML MM MO MS MT NA NE OM PA '
          'PK RO RS SI SK SL SN SO SV SX SY TG TJ TZ VN WS XK YE ZM',
      'rw':
          'AO AW BW BZ CW FJ GA GG HK JE KE KI ML MS MW NU PA PE RE SM SR SX '
          'SZ TG TO TV UA UG UY XK YT ZW',
      'so':
          'AW BI BY CR DK FI FJ GI GL GY HK HN HT KE KI KY LA MS NR NU SM TJ '
          'TL TM TO YT',
    };
    for (final MapEntry(key: code, value: countries) in same.entries) {
      expect(
        translationCatalogs[code]!.entries
            .where(
              (entry) =>
                  entry.key.startsWith('@country:') &&
                  entry.value == translationCatalogs['en']![entry.key],
            )
            .map((entry) => entry.key.substring('@country:'.length))
            .toSet(),
        countries.split(' ').toSet(),
        reason: code,
      );
    }
  });

  test('country names are translated and searchable across every catalog', () {
    for (final country in sourceCatalog.keys.where(
      (key) => key.startsWith('@country:'),
    )) {
      final code = country.substring('@country:'.length);
      for (final language in AppLanguage.values.where(
        (l) => l != AppLanguage.system,
      )) {
        final strings = AppStrings.forLanguage(language);
        final translated =
            translationCatalogs[language.storageValue]![country]!;
        expect(strings.countryName(' ${code.toLowerCase()} '), translated);
        expect(strings.countryMatches(code, translated), isTrue);
      }
    }
    expect(AppStrings.forLanguage(AppLanguage.english).countryName('zz'), 'ZZ');
  });

  test('accents do not count in a search, whatever the script', () {
    for (final (language, code, query) in [
      (AppLanguage.french, 'US', 'etats-unis'),
      (AppLanguage.french, 'SE', 'suede'),
      (AppLanguage.french, 'CI', "cote d'ivoire"),
      (AppLanguage.german, 'AT', 'osterreich'),
      (AppLanguage.polish, 'LV', 'lotwa'),
      (AppLanguage.vietnamese, 'DE', 'duc'),
      (AppLanguage.turkish, 'GB', 'birlesik krallik'),
      (AppLanguage.greek, 'GR', 'ελλαδα'),
      (AppLanguage.russian, 'TC', 'теркс'),
      (AppLanguage.arabic, 'DE', 'المانيا'),
    ]) {
      expect(
        AppStrings.forLanguage(language).countryMatches(code, query),
        isTrue,
        reason: query,
      );
    }
    expect(
      AppStrings.forLanguage(AppLanguage.french).countryMatches('FR', 'frank'),
      isFalse,
    );
    // Vowel signs are letters: without them, words would run together.
    expect(foldAccents('भारत'), 'भारत');
    for (final language in AppLanguage.values.where(
      (language) => language != AppLanguage.system,
    )) {
      final strings = AppStrings.forLanguage(language);
      for (final key in sourceCatalog.keys.where(
        (key) => key.startsWith('@country:'),
      )) {
        final code = key.substring('@country:'.length);
        final folded = foldAccents(strings.countryName(code));
        expect(folded.trim(), isNotEmpty, reason: '$language $code');
        expect(
          strings.countryMatches(code, folded),
          isTrue,
          reason: '$language $code',
        );
      }
    }
  });

  test('names follow the alphabet of the interface language', () {
    for (final (language, names) in [
      (AppLanguage.french, ['Allemagne', 'États-Unis', 'Oman', 'Royaume-Uni']),
      // Letters of their own, after the plain one or after Z.
      (AppLanguage.czech, ['Curaçao', 'Česko', 'Dánsko', 'Hongkong', 'Chile']),
      (AppLanguage.swedish, ['Zambia', 'Åland', 'Österrike']),
      (AppLanguage.german, ['Oman', 'Österreich', 'Pakistan']),
      (AppLanguage.turkish, ['Cezayir', 'Çad', 'Danimarka']),
      (AppLanguage.polish, ['Luksemburg', 'Łotwa', 'Macedonia']),
      (AppLanguage.ukrainian, ['Данія', 'Еквадор', 'Єгипет', 'Замбія']),
      (AppLanguage.persian, ['آلمان', 'اردن', 'بلژیک', 'پاکستان', 'تایلند']),
      // The vowel written first does not sort the word.
      (AppLanguage.thai, ['กรีซ', 'เกาหลีใต้', 'ไทย', 'ลาว']),
    ]) {
      expect(
        AppStrings.forLanguage(
          language,
        ).sortedByName(names.reversed, (name) => name),
        names,
        reason: language.name,
      );
    }
  });

  test('a country is found by a part of its name in the interface language '
      'or in English, and only by its whole name in another language', () {
    final english = AppStrings.forLanguage(AppLanguage.english);
    final french = AppStrings.forLanguage(AppLanguage.french);
    final german = AppStrings.forLanguage(AppLanguage.german);
    expect(german.countryName('FR'), 'Frankreich');
    // "frank" is the start of Frankfurt, and of France in German only.
    expect(english.countryMatches('FR', 'frank'), isFalse);
    expect(french.countryMatches('FR', 'frank'), isFalse);
    expect(german.countryMatches('FR', 'frank'), isTrue);
    for (final strings in [english, french, german]) {
      expect(strings.countryMatches('FR', ' FRANC '), isTrue);
      expect(strings.countryMatches('fr', 'fr'), isTrue);
      expect(strings.countryMatches('DE', 'germ'), isTrue);
    }
    expect(french.countryMatches('DE', 'allem'), isTrue);
    expect(german.countryMatches('DE', 'deutsch'), isTrue);
    expect(english.countryMatches('DE', 'allem'), isFalse);
    expect(english.countryMatches('DE', 'deutsch'), isFalse);
    expect(german.countryMatches('DE', 'allem'), isFalse);
    // Someone who types the name of a country in their own language is
    // still understood, once the name is complete.
    expect(english.countryMatches('DE', 'Deutschland'), isTrue);
    expect(english.countryMatches('DE', ' allemagne '), isTrue);
    expect(english.countryMatches('FR', 'Frankreich'), isTrue);
    expect(english.countryMatches('FR', ''), isTrue);
  });
}

List<String> _parameters(String text) => RegExp(
  r'\{[A-Za-z_][A-Za-z0-9_]*\}',
).allMatches(text).map((match) => match.group(0)!).toList()..sort();
