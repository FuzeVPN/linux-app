# SPDX-License-Identifier: MPL-2.0
"""Prepare the Linux faces used by the four multilingual rendering tests."""

import json
import os
import sys
from pathlib import Path

from fontTools.ttLib import TTFont


root = Path(os.environ.get("FUZEVPN_FONT_ROOT", "/usr/share/fonts"))
output = Path(sys.argv[1])
arabic = root / "truetype/noto/NotoSansArabic-Regular.ttf"
collection = root / "opentype/noto/NotoSansCJK-Regular.ttc"
for path, index, family, locales in (
    (arabic, 0, "Noto Sans Arabic", ["ar", "ur"]),
    (collection, 0, "Noto Sans CJK JP", ["ja"]),
    (collection, 3, "Noto Sans CJK TC", ["zh_Hant"]),
):
    with TTFont(path, fontNumber=index, lazy=True, recalcBBoxes=False) as font:
        # FontLoader cannot select a collection face by index. Copy the
        # untouched tables before inspecting them, without recompiling CJK.
        font.save(output / family, reorderTables=False)
        if font["name"].getDebugName(1) != family:
            raise ValueError(f"{path} face {index} is not {family}")
        cmap = font.getBestCmap()
        for language in locales:
            catalog = Path(f"lib/l10n/catalogs/{language}.json")
            label = json.loads(catalog.read_text(encoding="utf-8"))["Connexion rapide"]
            missing = [c for c in label if not cmap.get(ord(c))]
            if missing:
                raise ValueError(f"{family} lacks {language} glyphs: {missing}")
