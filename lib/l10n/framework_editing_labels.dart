// SPDX-License-Identifier: MPL-2.0
// Material's drawer button uses this for both its tooltip and accessibility.
const frameworkDrawerLabels = <String, String>{
  'ha': 'Buɗe menu',
  'mg': 'Sokafy ny menio',
  'so': 'Fur liiska',
  'yo': 'Ṣí àkójọ aṣàyàn',
  'ig': 'Mepee ndepụta nhọrọ',
  'rw': 'Fungura ibikubiyemo',
  'ps': 'غورنۍ پرانیزئ',
};

/// What a screen reader says when a dialog, a drop-down list or the side menu
/// opens, for languages absent from Flutter's own catalogs.
const frameworkRouteLabels =
    <String, ({String alert, String popup, String drawer})>{
      'ha': (
        alert: 'Faɗakarwa',
        popup: 'Menu mai tasowa',
        drawer: 'Menu na kewayawa',
      ),
      'mg': (
        alert: 'Fampandrenesana',
        popup: 'Menio mipoitra',
        drawer: 'Menio fitetezana',
      ),
      'so': (
        alert: 'Digniin',
        popup: 'Liiska soo booda',
        drawer: 'Liiska hagidda',
      ),
      'yo': (
        alert: 'Ìtanijí',
        popup: 'Àkójọ aṣàyàn agbéjáde',
        drawer: 'Àkójọ aṣàyàn ìtọ́sọ́nà',
      ),
      'ig': (
        alert: 'Ọkwa',
        popup: 'Ndepụta nhọrọ mmapụta',
        drawer: 'Ndepụta nhọrọ ịnyagharị',
      ),
      'rw': (
        alert: 'Integuza',
        popup: 'Ibikubiyemo bizamuka',
        drawer: 'Ibikubiyemo byo kuyobora',
      ),
    };

// Standard editing controls for languages absent from Flutter's own catalogs.
// Order: cut, copy, paste, select all, clear, search, look up, share.
const frameworkEditingLabels = <String, List<String>>{
  'ha': [
    "Yanke",
    "Kwafa",
    "Manna",
    "Zaɓi duka",
    "Share",
    "Nema",
    "Nemo bayani",
    "Raba",
  ],
  'mg': [
    'Hetezo',
    'Adikao',
    'Apetaho',
    'Safidio daholo',
    'Fafao',
    'Karohy',
    'Jereo',
    'Zarao',
  ],
  'so': [
    "Jar",
    "Nuqul ka samee",
    "Dheji",
    "Dooro dhammaan",
    "Nadiifi",
    "Raadi",
    "Eeg",
    "Wadaag",
  ],
  'yo': [
    "Gé",
    "Da kọ",
    "Lẹ̀ mọ́",
    "Yan gbogbo rẹ̀",
    "Pa rẹ́",
    "Wá",
    "Ṣàyẹ̀wò",
    "Pín",
  ],
  'ig': [
    'Bee',
    'Detuo',
    'Tapawa',
    'Họrọ ihe niile',
    'Hichapụ',
    'Chọọ',
    'Lelee',
    'Kekọrịta',
  ],
  'rw': [
    'Kata',
    'Koporora',
    'Shyiramo',
    'Hitamo byose',
    'Siba',
    'Shakisha',
    'Reba',
    'Sangira',
  ],
  'ps': [
    "پرې کول",
    "کاپي کول",
    "پېسټ کول",
    "ټول ټاکل",
    "پاکول",
    "لټون",
    "پلټل",
    "شریکول",
  ],
};
