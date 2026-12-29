// SPDX-License-Identifier: MPL-2.0

/// Accented letters under the plain letter that people type for them, for the
/// scripts of the interface languages. The escaped ones are the letters that
/// Hindi, Bengali, Punjabi and Odia write with a dot below.
const _plainLetters = <String, String>{
  'a': 'áàâäãåāăąảạấầẩẫậắằẳẵặ',
  'ae': 'æ',
  'b': 'ɓ',
  'c': 'çćč',
  'd': 'ďđɗ',
  'e': 'éèêëēĕėęěẻẽẹếềểễệə',
  'g': 'ğģ',
  'i': 'íìîïīĭįıĩỉị',
  'k': 'ķƙ',
  'l': 'ļľłĺ',
  'n': 'ñńňņǹṅ',
  'o': 'óòôöõøōŏőơỏọốồổỗộớờởỡợ',
  'oe': 'œ',
  'r': 'řŕŗ',
  's': 'śšşșṣ',
  'ss': 'ß',
  't': 'ťţț',
  'u': 'úùûüūŭůűųưũủụứừửữự',
  'y': 'ýÿỳỷỹỵƴ',
  'z': 'źżž',
  'α': 'ά',
  'ε': 'έ',
  'η': 'ή',
  'ι': 'ίϊΐ',
  'ο': 'ό',
  'σ': 'ς',
  'υ': 'ύϋΰ',
  'ω': 'ώ',
  'е': 'ё',
  'ا': 'أإآ',
  'ه': 'ة',
  'و': 'ؤ',
  'ي': 'ىیئ',
  'ك': 'ک',
  'क': '\u0958',
  'ख': '\u0959',
  'ग': '\u095a',
  'ज': '\u095b',
  'ड': '\u095c',
  'ढ': '\u095d',
  'फ': '\u095e',
  'य': '\u095f',
  'ড': '\u09dc',
  'ঢ': '\u09dd',
  'য': '\u09df',
  'ਲ': '\u0a33',
  'ਸ': '\u0a36',
  'ਖ': '\u0a59',
  'ਗ': '\u0a5a',
  'ਜ': '\u0a5b',
  'ਫ': '\u0a5e',
  'ଡ': '\u0b5c',
  'ଢ': '\u0b5d',
};

/// Letters that an alphabet counts as its own, when a plain sort would put
/// them elsewhere: each group gives a letter, then those that follow it.
/// The languages left out only need the plain letters above, except Chinese,
/// whose names keep the order of their characters.
const _ownLetters = <String, List<String>>{
  'az': ['c ç', 'e ə', 'g ğ', 'h x ı', 'k q', 'o ö', 's ş', 'u ü'],
  'cs': ['c č', 'h ch', 'r ř', 's š', 'z ž'],
  'da': ['z æ ø å'],
  'es': ['n ñ'],
  'et': ['s š z ž', 'w õ ä ö ü'],
  'fa': ['آ ا', 'ب پ', 'ج چ', 'ز ژ', 'ک گ', 'و ه'],
  'fi': ['z å ä ö'],
  'ha': ['b ɓ', 'd ɗ', 'k ƙ', 'y ƴ'],
  'hr': ['c č ć', 'd dž đ', 'l lj', 'n nj', 's š', 'z ž'],
  'hu': ['c cs', 'g gy', 'n ny', 'o ö ő', 's sz', 'u ü ű', 'z zs'],
  'ig': ['i ị', 'n ṅ', 'o ọ', 'u ụ'],
  'kk': ['а ә', 'г ғ', 'к қ', 'н ң', 'о ө', 'у ұ ү', 'х һ', 'ы і'],
  'lo': ['ຈ ສ', 'ຫ ໜ ໝ'],
  'lt': ['c č', 's š', 'z ž'],
  'lv': ['c č', 'g ģ', 'k ķ', 'l ļ', 'n ņ', 's š', 'z ž'],
  'nb': ['z æ ø å'],
  'pa': ['ਔ ਸ ਹ'],
  'pl': ['a ą', 'c ć', 'e ę', 'l ł', 'n ń', 'o ó', 's ś', 'z ź ż'],
  'ps': [
    'آ ا',
    'ب پ',
    'ت ټ',
    'ج ځ چ څ',
    'د ډ',
    'ر ړ',
    'ز ژ ږ',
    'ش ښ',
    'ک ګ گ',
    'ن ڼ',
    'و ه',
    'ی ې',
  ],
  'ro': ['a ă â', 'i î', 's ș', 't ț'],
  'sk': ['a ä', 'c č', 'h ch', 'o ô', 's š', 'z ž'],
  'sl': ['c č', 's š', 'z ž'],
  'sq': ['c ç', 'd dh', 'e ë', 'g gj', 'l ll', 'n nj', 'r rr', 's sh', 't th'],
  'sr': ['д ђ', 'и ј', 'л љ', 'н њ', 'т ћ', 'ч џ'],
  'sv': ['z å ä ö'],
  'tr': ['c ç', 'g ğ', 'h ı', 'o ö', 's ş', 'u ü'],
  'uk': ['г ґ', 'е є', 'и і ї'],
  'ta': ['வ ழ ள ற ன ஜ'],
  'ur': [
    'ا آ',
    'ب پ',
    'ت ٹ',
    'ج چ',
    'د ڈ',
    'ر ڑ',
    'ز ژ',
    'ک گ',
    'ن ں',
    'و ہ ھ',
    'ی ے',
  ],
  'uz': ['z oʻ o‘ gʻ g‘ sh ch'],
  'vi': ['d đ'],
  'yo': ['e ẹ', 'o ọ', 's ṣ'],
};

final Map<String, String> _folded = {
  for (final MapEntry(key: plain, value: accented) in _plainLetters.entries)
    for (final rune in accented.runes) String.fromCharCode(rune): plain,
};

// Combining accents, vowel points of Hebrew and Arabic, dots below of the
// Indian scripts, invisible joiners, and every form of the apostrophe. The
// vowel signs of the Indian and South-East Asian scripts are letters: they
// stay.
final _marks = RegExp(
  '[\u0300-\u036f\u0591-\u05bd\u05bf-\u05c7\u0640\u064b-\u065f\u0670'
  '\u093c\u09bc\u0a3c\u0b3c\u0cbc\u00ad\u200b-\u200f\u2060\ufeff'
  '\'"‘’ʻʼ՚׳״]',
);

final _thaiOrLaoVowelFirst = RegExp('([\u0e40-\u0e44\u0ec0-\u0ec4])(.)');

/// [text] in lower case without its accents, for a search: "etats" is found
/// in "États-Unis" and "cote d'ivoire" in "Côte d’Ivoire".
String foldAccents(String text) => text
    .toLowerCase()
    .replaceAll(_marks, '')
    .split('')
    .map((letter) => _folded[letter] ?? letter)
    .join();

/// What orders [name] in a list written in the language of [catalogCode].
String nameSortKey(String name, String catalogCode) {
  var key = name.toLowerCase();
  for (final group in _ownLetters[catalogCode] ?? const <String>[]) {
    final [letter, ...following] = group.split(' ');
    for (final (index, own) in following.indexed) {
      // After every name that goes on with the letter itself.
      key = key.replaceAll(own, '$letter${'\uffff' * (index + 1)}');
    }
  }
  // Thai and Lao write some vowels before the consonant that sorts the word.
  return foldAccents(
    key,
  ).replaceAllMapped(_thaiOrLaoVowelFirst, (match) => '${match[2]}${match[1]}');
}
