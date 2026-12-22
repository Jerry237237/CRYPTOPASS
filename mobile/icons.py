"""Icônes LARACRYPT — police Material Design Icons (Apache 2.0).

La police est embarquée dans assets/fonts/ ; aucun accès réseau n'est
nécessaire. Les glyphes sont les points de code officiels de la version
7.4.47 de MaterialDesignIcons-Webfont.
"""

import os

FONT_FILENAME = "materialdesignicons-webfont.ttf"
FONT_NAME = "MDI"

# name -> point de code (chaîne hexadécimale du CSS officiel)
GLYPHS = {
    "account": "F0004",
    "account-group": "F0849",
    "alert-circle": "F0028",
    "arrow-left": "F004D",
    "arrow-right": "F0054",
    "backup-restore": "F006F",
    "backspace": "F006E",
    "cached": "F00E8",
    "camera": "F0100",
    "chart-bar": "F0128",
    "check": "F012C",
    "check-circle": "F05E0",
    "chevron-left": "F0141",
    "chevron-right": "F0142",
    "clock-outline": "F0150",
    "close": "F0156",
    "content-copy": "F018F",
    "delete": "F01B4",
    "eye": "F0208",
    "eye-off": "F0209",
    "fingerprint": "F0237",
    "image-multiple": "F02F9",
    "information": "F02FC",
    "key-variant": "F030B",
    "keyboard": "F030C",
    "lock": "F033E",
    "lock-open-variant": "F0FC6",
    "magnify": "F0349",
    "numeric": "F03A0",
    "plus": "F0415",
    "power": "F0425",
    "qrcode": "F0432",
    "refresh": "F0450",
    "shield-check": "F0565",
    "shield-lock-outline": "F0CCC",
    "speedometer": "F04C5",
    "test-tube": "F0668",
    "theme-light-dark": "F050E",
    "timer": "F13AB",
}

_ALGORITHM_ICONS = {
    "RSA": "key-variant",
    "ELGAMAL": "shield-check",
    "KNAPSACK": "numeric",
}


def font_path():
    """Chemin absolu du fichier TTF, depuis la racine du dépôt."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "assets", "fonts", FONT_FILENAME)


def glyph(name):
    """Caractère Unicode de l'icône demandée (ex : glyph('plus'))."""
    try:
        return chr(int(GLYPHS[name], 16))
    except KeyError:
        raise ValueError(f"Icône inconnue : {name}") from None


def algorithm_icon(algo):
    """Icône représentant un algorithme (RSA, ELGAMAL, KNAPSACK)."""
    return _ALGORITHM_ICONS.get(algo, "information")
