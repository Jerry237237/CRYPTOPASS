"""LARACRYPT — Authenticator 2FA hors ligne.

Simulation d'une application d'authentification à deux facteurs (type
Google Authenticator) entièrement hors ligne :

  Module 1 — AuthLock            : verrouillage local (inscription /
                                   connexion e-mail ou nom d'utilisateur)
  Module 2 — AuthenticatorVault  : comptes enrôlés et codes 6 chiffres
                                   renouvelés toutes les 30 secondes,
                                   dérivés de RSA, ElGamal ou du sac à
                                   dos de Merkle-Hellman
  Module 3 — QRBridge            : génération et lecture de QR codes
                                   d'enrôlement (repli : saisie manuelle)
  Module 4 — ServerVerifier      : simulateur de service distant qui
                                   enrôle et vérifie les codes

Persistance : SQLite locale (aucun serveur, aucune base distante).
"""

import json
import os
from concurrent.futures import ThreadPoolExecutor

from kivy.app import App
from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.core.text import LabelBase
from kivy.core.window import Window
from kivy.metrics import dp, sp
from kivy.uix.anchorlayout import AnchorLayout
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserIconView
from kivy.uix.floatlayout import FloatLayout
from kivy.uix.image import AsyncImage, Image
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import ScreenManager, Screen
from kivy.uix.scrollview import ScrollView
from kivy.uix.spinner import Spinner
from kivy.uix.textinput import TextInput
from kivy.uix.widget import Widget
from kivy.graphics import Color, RoundedRectangle

from mobile.db import AppDatabase
from mobile import otp_engine
from mobile import verifier as otp_verifier
from mobile import qr_bridge
from mobile import benchmark
from mobile import icons

ALGO_LABELS = {
    "RSA": "RSA",
    "ELGAMAL": "ElGamal",
    "KNAPSACK": "Merkle-Hellman",
}

THEMES = {
    "clair": {
        "BACKGROUND": (0.973, 0.965, 0.949, 1),
        "CARD": (1, 1, 1, 1),
        "FIELD": (0.941, 0.929, 0.902, 1),
        "TEXT": (0.13, 0.12, 0.10, 1),
        "GREY": (0.50, 0.47, 0.42, 1),
    },
    "sombre": {
        "BACKGROUND": (0.043, 0.043, 0.055, 1),
        "CARD": (0.110, 0.110, 0.145, 1),
        "FIELD": (0.165, 0.165, 0.210, 1),
        "TEXT": (0.94, 0.93, 0.90, 1),
        "GREY": (0.66, 0.64, 0.60, 1),
    },
}

# Or LARACRYPT : or profond sur thème clair, or lumineux sur fond noir.
ACCENTS = {
    "clair": (0.620, 0.471, 0.106, 1),
    "sombre": (0.851, 0.686, 0.255, 1),
}

# Texte posé sur un fond accentué (or) : blanc sur or foncé,
# noir sur or clair.
ACCENT_TEXT = {
    "clair": (1, 1, 1, 1),
    "sombre": (0.10, 0.08, 0.02, 1),
}

STATUS_OK = (0.20, 0.65, 0.35, 1)
STATUS_ERROR = (0.85, 0.25, 0.25, 1)

_current_theme = {"mode": "clair"}


def theme_colors():
    return THEMES[_current_theme["mode"]]


def accent_color():
    return ACCENTS[_current_theme["mode"]]


ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "mobile", "assets")

# Police d'icônes Material Design Icons (embarquée, hors ligne).
LabelBase.register(name=icons.FONT_NAME, fn_regular=icons.font_path())


# ----------------------------------------------------------------------
# Widgets de base
# ----------------------------------------------------------------------

def create_button(text, height=52, font_size=16, accent=False, icon=None):
    """Bouton arrondi ; avec icon=<nom MDI>, icône + texte centrés."""
    colors = theme_colors()
    text_color = (ACCENT_TEXT[_current_theme["mode"]] if accent
                  else colors["TEXT"])
    btn = Button(
        text="" if icon else text,
        size_hint=(1, None),
        height=dp(height),
        font_size=sp(font_size),
        background_normal="",
        background_down="",
        background_color=(0, 0, 0, 0),
        color=text_color,
    )

    def paint(widget, *args):
        widget.canvas.clear()
        with widget.canvas:
            Color(*(accent_color() if accent else colors["CARD"]))
            RoundedRectangle(pos=widget.pos, size=widget.size, radius=[dp(height / 2)])

    btn.bind(pos=paint, size=paint)

    if icon:
        row = BoxLayout(spacing=dp(8), size_hint=(None, None))
        glyph_label = Label(
            text=icons.glyph(icon), font_name=icons.FONT_NAME,
            font_size=sp(font_size + 4), color=text_color,
            size_hint=(None, 1))
        text_label = Label(text=text, font_size=sp(font_size),
                           bold=accent, color=text_color,
                           size_hint=(None, 1))
        row.add_widget(glyph_label)
        row.add_widget(text_label)

        def sync_row(*_args):
            row.width = (glyph_label.texture_size[0] + dp(8)
                         + text_label.texture_size[0])
            row.height = max(glyph_label.texture_size[1],
                             text_label.texture_size[1])

        glyph_label.bind(texture_size=sync_row)
        text_label.bind(texture_size=sync_row)
        content = AnchorLayout()
        content.add_widget(row)
        btn.add_widget(content)
        btn.label_text = text_label

    return btn


def create_glyph_button(icon_name, height=46, font_size=20, accent=False):
    """Bouton contenant uniquement une icône."""
    return create_button("", height=height, font_size=font_size,
                         accent=accent, icon=icon_name)


def create_input(hint, password=False, height=52):
    colors = theme_colors()
    return TextInput(
        hint_text=hint,
        password=password,
        multiline=False,
        size_hint=(1, None),
        height=dp(height),
        font_size=sp(16),
        background_normal="",
        background_active="",
        background_color=colors["FIELD"],
        foreground_color=colors["TEXT"],
        cursor_color=accent_color(),
        hint_text_color=colors["GREY"],
        padding=[dp(14), dp(14), dp(14), dp(14)],
        write_tab=False,
    )


def create_label(text, font_size=16, bold=False, color_key="TEXT", halign="center"):
    colors = theme_colors()
    lines = text.count("\n") + 1
    label = Label(
        text=text,
        font_size=sp(font_size),
        bold=bold,
        color=colors[color_key],
        halign=halign,
        valign="middle",
        size_hint=(1, None),
        height=dp(int(font_size * 1.35) * lines + 12),
    )
    label.bind(width=lambda w, width: setattr(w, "text_size", (width, None)))
    return label


def create_status():
    label = create_label("", 14, color_key="GREY")
    label.height = dp(36)
    return label


def section_title(text):
    return create_label(text, 14, bold=True, color_key="GREY", halign="left")


def logo_image(size_dp):
    return Image(
        source=os.path.join(ASSETS_DIR, "logo_laracrypt.jpg"),
        size_hint=(None, None),
        size=(dp(size_dp), dp(size_dp)),
        pos_hint={"center_x": 0.5},
    )


# ----------------------------------------------------------------------
# Tâches asynchrones (génération de clés, enrôlement QR)
# ----------------------------------------------------------------------

class Task:
    def __init__(self):
        self.result = None
        self.error = None


# ----------------------------------------------------------------------
# Module 1 — AuthLock : écrans de verrouillage local
# ----------------------------------------------------------------------

class WelcomeScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        colors = theme_colors()
        root = BoxLayout(orientation="vertical", padding=dp(32), spacing=dp(14))

        root.add_widget(Label(size_hint=(1, 0.8)))
        root.add_widget(logo_image(150))

        root.add_widget(create_label("Bienvenue dans\nLARACRYPT", 28, bold=True))
        root.add_widget(create_label(
            "Simulateur 2FA : RSA, Merkle-Hellman\n& ElGamal", 15, color_key="GREY"))

        root.add_widget(Label(size_hint=(1, 1)))

        self.btn_start = create_button("Commencer", accent=True,
                                       icon="arrow-right")
        self.btn_start.bind(on_release=self.on_start)
        root.add_widget(self.btn_start)

        self.btn_guest = create_button("Utiliser sans compte", height=44,
                                       font_size=14, icon="account")
        self.btn_guest.bind(on_release=self.on_guest)
        root.add_widget(self.btn_guest)

        root.add_widget(Label(size_hint=(1, 0.5)))
        self.add_widget(root)

    def on_pre_enter(self, *args):
        self.btn_start.text = (
            "Se connecter" if App.get_running_app().db.has_users() else "Commencer"
        )

    def on_start(self, instance):
        if App.get_running_app().db.has_users():
            self.manager.current = "login"
        else:
            self.manager.current = "register"

    def on_guest(self, instance):
        App.get_running_app().enter_vault()


class RegisterScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        root = BoxLayout(orientation="vertical", padding=dp(28), spacing=dp(12))

        header = self._header("Créer le verrou local")
        root.add_widget(header)

        self.field_email = create_input("Adresse e-mail")
        self.field_username = create_input("Nom d'utilisateur")
        self.field_password = create_input("Mot de passe", password=True)
        self.field_confirm = create_input("Confirmer le mot de passe", password=True)
        self.status = create_status()

        for widget in (self.field_email, self.field_username,
                       self.field_password, self.field_confirm):
            root.add_widget(widget)
        root.add_widget(self.status)
        root.add_widget(Label(size_hint=(1, 1)))

        btn = create_button("Créer le compte", accent=True, icon="check")
        btn.bind(on_release=self.on_submit)
        root.add_widget(btn)
        self.add_widget(root)

    def _header(self, title):
        header = BoxLayout(size_hint=(1, None), height=dp(52), spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14, icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=self.go_back)
        header.add_widget(back)
        label = create_label(title, 19, bold=True, halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        return header

    def go_back(self, *_):
        self.manager.current = "welcome"

    def on_submit(self, instance):
        if self.field_password.text != self.field_confirm.text:
            self.status.text = "Les mots de passe ne correspondent pas."
            self.status.color = STATUS_ERROR
            return

        ok, message = App.get_running_app().db.register_user(
            self.field_email.text, self.field_username.text, self.field_password.text
        )
        self.status.text = message
        self.status.color = STATUS_OK if ok else STATUS_ERROR
        if ok:
            Clock.schedule_once(lambda *_: App.get_running_app().enter_vault(), 0.4)


class LoginScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        root = BoxLayout(orientation="vertical", padding=dp(28), spacing=dp(12))

        header = BoxLayout(size_hint=(1, None), height=dp(52), spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14, icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=lambda *_: setattr(self.manager, "current", "welcome"))
        header.add_widget(back)
        label = create_label("Verrou local", 19, bold=True, halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        root.add_widget(header)

        root.add_widget(logo_image(90))
        self.field_identifier = create_input("E-mail ou nom d'utilisateur")
        self.field_password = create_input("Mot de passe", password=True)
        self.status = create_status()

        root.add_widget(self.field_identifier)
        root.add_widget(self.field_password)
        root.add_widget(self.status)
        root.add_widget(Label(size_hint=(1, 1)))

        btn = create_button("Déverrouiller", accent=True,
                            icon="lock-open-variant")
        btn.bind(on_release=self.on_login)
        root.add_widget(btn)
        self.add_widget(root)

    def on_login(self, instance):
        ok, user, message = App.get_running_app().db.verify_login(
            self.field_identifier.text, self.field_password.text
        )
        self.status.text = message
        self.status.color = STATUS_OK if ok else STATUS_ERROR
        if ok:
            Clock.schedule_once(lambda *_: App.get_running_app().enter_vault(), 0.3)


# ----------------------------------------------------------------------
# Module 2 — AuthenticatorVault : coffre des comptes, codes 30 s
# ----------------------------------------------------------------------

class CountdownBar(BoxLayout):
    """Fine barre indiquant le temps restant de la fenêtre de 30 s."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.size_hint = (1, None)
        self.height = dp(5)
        self.fraction = 1.0

        with self.canvas:
            Color(0.82, 0.84, 0.88, 1)
            self.track = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(2)])
            Color(*accent_color())
            self.fill = RoundedRectangle(pos=self.pos, size=(0, 0), radius=[dp(2)])

        self.bind(pos=self._repaint, size=self._repaint)

    def _repaint(self, *args):
        self.track.pos = self.pos
        self.track.size = self.size
        self.fill.pos = self.pos
        self.fill.size = (self.width * max(0.0, min(1.0, self.fraction)), self.height)

    def set_fraction(self, fraction):
        self.fraction = fraction
        self._repaint()


class AccountCard(BoxLayout):
    """Carte d'un compte : service, badge algo, code 6 chiffres, rebours."""

    def __init__(self, account, on_delete, width_dp=340, **kwargs):
        super().__init__(**kwargs)
        self.account = account
        self.on_delete = on_delete
        self.orientation = "vertical"
        self.padding = dp(16)
        self.spacing = dp(8)
        self.size_hint = (None, None)
        self.width = dp(width_dp)
        self.height = dp(200)
        self.last_counter = None

        colors = theme_colors()

        def paint(widget, *args):
            widget.canvas.before.clear()
            with widget.canvas.before:
                Color(*colors["CARD"])
                RoundedRectangle(pos=widget.pos, size=widget.size, radius=[dp(18)])

        self.bind(pos=paint, size=paint)

        top = BoxLayout(size_hint=(1, None), height=dp(26), spacing=dp(8))
        service = create_label(account["service"], 17, bold=True, halign="left")
        service.size_hint_x = 1
        top.add_widget(service)

        badge = create_label(ALGO_LABELS.get(account["algo"], account["algo"]), 12,
                             color_key="GREY")
        badge.size_hint = (None, 1)
        badge.width = dp(110)
        top.add_widget(badge)

        self.add_widget(top)

        self.lbl_code = Label(
            text="— — —", font_size=sp(34), bold=True, color=colors["TEXT"],
            size_hint=(1, None), height=dp(50),
        )
        self.add_widget(self.lbl_code)

        self.bar = CountdownBar()
        self.add_widget(self.bar)

        self.lbl_meta = create_label("", 12, color_key="GREY", halign="left")
        self.lbl_meta.height = dp(18)
        self.add_widget(self.lbl_meta)

        actions = BoxLayout(size_hint=(1, None), height=dp(34),
                            spacing=dp(8))
        btn_copy = create_button("Copier", height=34, font_size=12,
                                 icon="content-copy")
        btn_copy.bind(on_release=lambda *_: self._copy_code())
        actions.add_widget(btn_copy)
        btn_delete = create_button("Supprimer", height=34, font_size=12,
                                   icon="delete")
        btn_delete.bind(on_release=lambda *_: self.on_delete(self.account))
        actions.add_widget(btn_delete)
        self.add_widget(actions)

        self.refresh(force=True)

    def _copy_code(self):
        code = self.lbl_code.text.replace(" ", "")
        if code and code not in ("— — —", "erreur"):
            Clipboard.copy(code)
            self.lbl_meta.text = "Code copié dans le presse-papiers"

    def match_filter(self, query):
        query = (query or "").lower()
        return (query in self.account["service"].lower()
                or query in (self.account["identifiant"] or "").lower())

    def refresh(self, force=False):
        t = otp_engine.time_counter()
        if not force and t == self.last_counter:
            remaining = otp_engine.remaining_seconds()
            self.bar.set_fraction(remaining / otp_engine.WINDOW_SECONDS)
            return

        self.last_counter = t
        try:
            result = otp_engine.generate_otp(self.account["algo"],
                                             self.account["keys"], t)
        except Exception:
            self.lbl_code.text = "erreur"
            return

        code = result["otp"]
        self.lbl_code.text = f"{code[:3]} {code[3:]}"
        remaining = result["remaining_sec"]
        self.bar.set_fraction(remaining / otp_engine.WINDOW_SECONDS)
        self.lbl_meta.text = (f"{self.account['identifiant']}  ·  "
                              f"{result['elapsed_ms']:.2f} ms  ·  {remaining} s")


class VaultScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.root_layout = BoxLayout(orientation="vertical", padding=dp(16),
                                     spacing=dp(10))

        appbar = BoxLayout(size_hint=(1, None), height=dp(54), spacing=dp(10))
        title = create_label("LARACRYPT", 22, bold=True, halign="left")
        title.size_hint_x = 1
        appbar.add_widget(title)

        btn_theme = create_button("Thème", height=46, font_size=12,
                                  icon="theme-light-dark")
        btn_theme.size_hint_x = None
        btn_theme.width = dp(104)
        btn_theme.bind(on_release=self.toggle_theme)
        appbar.add_widget(btn_theme)
        self.root_layout.add_widget(appbar)

        actions_row = BoxLayout(size_hint=(1, None), height=dp(48),
                                spacing=dp(8))
        btn_bench = create_button("Comparer", height=46, font_size=13,
                                  icon="speedometer")
        btn_bench.bind(on_release=lambda *_: setattr(self.manager, "current",
                                                     "algorithms"))
        actions_row.add_widget(btn_bench)

        btn_verifier = create_button("Vérifier", height=46, font_size=13,
                                     icon="shield-check")
        btn_verifier.bind(on_release=lambda *_: setattr(self.manager, "current",
                                                        "verifier"))
        actions_row.add_widget(btn_verifier)

        btn_lock = create_button("Verrouiller", height=46, font_size=13,
                                 icon="lock")
        btn_lock.bind(on_release=self.lock_app)
        actions_row.add_widget(btn_lock)
        self.root_layout.add_widget(actions_row)

        search_row = BoxLayout(size_hint=(1, None), height=dp(46),
                               spacing=dp(8))
        search_icon = Label(text=icons.glyph("magnify"),
                            font_name=icons.FONT_NAME, font_size=sp(20),
                            color=theme_colors()["GREY"],
                            size_hint=(None, 1), width=dp(28))
        search_row.add_widget(search_icon)
        self.field_search = create_input("Rechercher des comptes", height=46)
        self.field_search.bind(text=lambda w, t: self.apply_filter(t))
        search_row.add_widget(self.field_search)
        self.root_layout.add_widget(search_row)

        self.list_container = BoxLayout(orientation="vertical", size_hint_y=None,
                                        spacing=dp(12), padding=[0, dp(4)])
        scroll = ScrollView()
        scroll.add_widget(self.list_container)
        self.root_layout.add_widget(scroll)

        self.lbl_empty = create_label(
            "Aucun compte pour l'instant.\n"
            "Utilisez « Ajouter un compte » ci-dessous.",
            15, color_key="GREY")
        self.root_layout.add_widget(self.lbl_empty)

        self.btn_add = create_button("Ajouter un compte", height=dp(56),
                                     font_size=15, accent=True,
                                     icon="plus")
        self.btn_add.bind(on_release=self.open_add_sheet)
        self.root_layout.add_widget(self.btn_add)
        self.add_widget(self.root_layout)

        self.cards = []
        self._tick_event = None

    def on_pre_enter(self, *args):
        self.rebuild()
        if self._tick_event is None:
            self._tick_event = Clock.schedule_interval(self.tick, 1)

    def on_leave(self, *args):
        if self._tick_event is not None:
            self._tick_event.cancel()
            self._tick_event = None

    def tick(self, dt):
        for card in self.cards:
            card.refresh()
        return True

    def rebuild(self):
        self.list_container.clear_widgets()
        self.cards = []
        width_dp = (App.get_running_app().sm.width - dp(36)) / 1.0
        accounts = App.get_running_app().db.list_accounts()

        for account in accounts:
            card = AccountCard(account, self.confirm_delete, width_dp=width_dp)
            self.cards.append(card)
            self.list_container.add_widget(card)

        self.lbl_empty.text = ("Aucun compte pour l'instant.\nUtilisez "
                               "« Ajouter un compte » ci-dessous."
                               if not self.cards else "")
        self.apply_filter(self.field_search.text)

    def apply_filter(self, query):
        visible = 0
        for card in self.cards:
            shown = card.match_filter(query)
            card.height = dp(200) if shown else 0
            card.opacity = 1 if shown else 0
            if shown:
                visible += 1
        self.list_container.height = visible * dp(212)

    def confirm_delete(self, account):
        content = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(12))
        content.add_widget(create_label(
            f"Supprimer le compte\n{account['service']} ?", 16))
        btns = BoxLayout(spacing=dp(10), size_hint=(1, None), height=dp(48))
        btn_no = create_button("Annuler", icon="close")
        btn_yes = create_button("Supprimer", accent=True, icon="delete")
        btns.add_widget(btn_no)
        btns.add_widget(btn_yes)
        content.add_widget(btns)

        popup = Popup(title="Confirmation", content=content, size_hint=(0.8, 0.4))
        btn_no.bind(on_release=popup.dismiss)
        btn_yes.bind(on_release=lambda *_: self._do_delete(account, popup))
        popup.open()

    def _do_delete(self, account, popup):
        App.get_running_app().db.delete_account(account["id"])
        popup.dismiss()
        self.rebuild()

    def open_add_sheet(self, instance):
        content = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14))
        content.add_widget(create_label("Ajouter un compte", 18, bold=True,
                                        halign="left"))

        btn_scan = create_button("Scanner un code QR", accent=True,
                                 icon="qrcode")
        btn_scan.bind(on_release=lambda *_: self._go(popup, "scanner"))
        content.add_widget(btn_scan)

        btn_manual = create_button("Saisir une clé de configuration",
                                   icon="keyboard")
        btn_manual.bind(on_release=lambda *_: self._go(popup, "add_account"))
        content.add_widget(btn_manual)

        btn_cancel = create_button("Annuler", height=42, font_size=14,
                                   icon="close")
        btn_cancel.bind(on_release=popup.dismiss)
        content.add_widget(btn_cancel)

        popup = Popup(title="Ajouter un compte", content=content,
                      size_hint=(0.85, 0.45))
        popup.open()

    def _go(self, popup, screen_name):
        popup.dismiss()
        self.manager.current = screen_name

    def toggle_theme(self, instance):
        app = App.get_running_app()
        new_mode = "sombre" if _current_theme["mode"] == "clair" else "clair"
        app.save_settings({"mode": new_mode})
        app.rebuild_interface()

    def lock_app(self, instance):
        app = App.get_running_app()
        app.rebuild_interface()
        app.sm.current = "login" if app.db.has_users() else "welcome"


# ----------------------------------------------------------------------
# Ajout manuel d'un compte
# ----------------------------------------------------------------------

class AddAccountScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._pending = None
        root = BoxLayout(orientation="vertical", padding=dp(24), spacing=dp(10))

        header = BoxLayout(size_hint=(1, None), height=dp(52), spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14, icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=lambda *_: setattr(self.manager, "current", "vault"))
        header.add_widget(back)
        label = create_label("Saisir les détails du compte", 18, bold=True,
                             halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        root.add_widget(header)

        root.add_widget(section_title("Nom du compte"))
        self.field_service = create_input("Ex : Google (alex.martin@gmail.com)")
        root.add_widget(self.field_service)

        root.add_widget(section_title("Identifiant"))
        self.field_identifiant = create_input("Ex : alex.martin@gmail.com")
        root.add_widget(self.field_identifiant)

        root.add_widget(section_title("Algorithme cryptographique"))
        self.spinner_algo = Spinner(
            text="RSA",
            values=("RSA", "ElGamal", "Merkle-Hellman (Sac à dos)"),
            size_hint=(1, None), height=dp(48), font_size=sp(15),
        )
        root.add_widget(self.spinner_algo)

        root.add_widget(create_label(
            "Le compte dérive son code du compteur temporel (30 s).\n"
            "Les clés de simulation sont générées sur l'appareil.",
            13, color_key="GREY", halign="left"))

        self.status = create_status()
        root.add_widget(self.status)
        root.add_widget(Label(size_hint=(1, 1)))

        self.btn_add = create_button("Ajouter au coffre", accent=True,
                                     icon="plus")
        self.btn_add.bind(on_release=self.on_add)
        root.add_widget(self.btn_add)
        self.add_widget(root)

    def _algo_from_spinner(self):
        text = self.spinner_algo.text
        if text.startswith("RSA"):
            return "RSA"
        if text.startswith("ElGamal"):
            return "ELGAMAL"
        return "KNAPSACK"

    def on_add(self, instance):
        service = self.field_service.text.strip()
        identifiant = self.field_identifiant.text.strip()
        if not service:
            self.status.text = "Le nom du compte est requis."
            self.status.color = STATUS_ERROR
            return

        algo = self._algo_from_spinner()
        self._pending = (service, identifiant, algo)
        self.status.text = f"Génération des clés {ALGO_LABELS[algo]}…"
        self.status.color = theme_colors()["GREY"]
        self.btn_add.disabled = True
        App.get_running_app().run_async(otp_engine.generate_keys,
                                        self._on_keys_generated, algo)

    def _on_keys_generated(self, task):
        self.btn_add.disabled = False
        if task.error is not None:
            self.status.text = f"Échec de génération : {task.error}"
            self.status.color = STATUS_ERROR
            return

        service, identifiant, algo = self._pending
        account_id, message = App.get_running_app().db.add_account(
            service, identifiant, algo, task.result)
        if account_id is None:
            self.status.text = message
            self.status.color = STATUS_ERROR
            return

        self.status.text = "Compte ajouté."
        self.status.color = STATUS_OK
        self.field_service.text = ""
        self.field_identifiant.text = ""
        Clock.schedule_once(lambda *_: setattr(self.manager, "current", "vault"), 0.4)


# ----------------------------------------------------------------------
# Module 3 — QRBridge : scanner / importer un QR d'enrôlement
# ----------------------------------------------------------------------

class ScannerScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.zbarcam = None
        root = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(10))

        header = BoxLayout(size_hint=(1, None), height=dp(52), spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14, icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=lambda *_: self.manager.current and
                  setattr(self.manager, "current", "vault"))
        header.add_widget(back)
        label = create_label("Scanner un code QR", 18, bold=True, halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        root.add_widget(header)

        self.camera_slot = BoxLayout(size_hint=(1, 1))
        root.add_widget(self.camera_slot)

        self.lbl_hint = create_label(
            "Placez le code QR (RSA, Merkle-Hellman ou ElGamal)\n"
            "dans le cadre pour le scanner.", 14, color_key="GREY")
        root.add_widget(self.lbl_hint)

        self.btn_import = create_button("Importer une image QR", accent=True,
                                        icon="image-multiple")
        self.btn_import.bind(on_release=self.open_filechooser)
        root.add_widget(self.btn_import)

        self.status = create_status()
        root.add_widget(self.status)
        self.add_widget(root)

    def on_pre_enter(self, *args):
        self.status.text = ""
        if qr_bridge.has_decoder():
            self._try_start_camera()
        else:
            self.camera_slot.clear_widgets()
            self.lbl_hint.text = (
                "Décodeur QR indisponible sur cet appareil.\n"
                "Importez une image QR ou saisissez la clé manuellement.")

    def on_leave(self, *args):
        self._stop_camera()

    def _try_start_camera(self):
        self.camera_slot.clear_widgets()
        try:
            from kivy_garden.zbarcam import ZBarCam
            self.zbarcam = ZBarCam()
            self.zbarcam.bind(symbols=self._on_symbols)
            self.camera_slot.add_widget(self.zbarcam)
        except Exception:
            self.zbarcam = None
            self.lbl_hint.text = (
                "Caméra indisponible sur cet appareil.\n"
                "Importez une image QR depuis la galerie ci-dessous.")

    def _stop_camera(self):
        if self.zbarcam is not None:
            try:
                self.zbarcam.release()
            except Exception:
                pass
            self.zbarcam = None
            self.camera_slot.clear_widgets()

    def _on_symbols(self, widget, symbols):
        for symbol in symbols:
            payload = qr_bridge.parse_payload(symbol.data)
            if payload is not None:
                self._stop_camera()
                self.enroll_payload(payload)
                return

    def open_filechooser(self, instance):
        chooser = FileChooserIconView(filters=["*.png", "*.jpg", "*.jpeg"],
                                      path=os.path.expanduser("~"))
        layout = BoxLayout(orientation="vertical", spacing=dp(8), padding=dp(8))
        layout.add_widget(chooser)
        btns = BoxLayout(size_hint=(1, None), height=dp(46), spacing=dp(8))
        btn_cancel = create_button("Annuler", icon="close")
        btn_pick = create_button("Choisir cette image", accent=True,
                                 icon="check")
        btns.add_widget(btn_cancel)
        btns.add_widget(btn_pick)
        layout.add_widget(btns)

        popup = Popup(title="Choisir une image QR", content=layout,
                      size_hint=(0.9, 0.85))
        btn_cancel.bind(on_release=popup.dismiss)
        btn_pick.bind(on_release=lambda *_: self._pick_file(chooser, popup))
        popup.open()

    def _pick_file(self, chooser, popup):
        selection = chooser.selection
        popup.dismiss()
        if not selection:
            return

        if not qr_bridge.has_decoder():
            self.status.text = "Décodeur QR indisponible : utilisez la saisie manuelle."
            self.status.color = STATUS_ERROR
            return

        payload = qr_bridge.decode_image_file(selection[0])
        if payload is None:
            self.status.text = "Aucun code QR d'enrôlement détecté dans l'image."
            self.status.color = STATUS_ERROR
            return

        self.enroll_payload(payload)

    def enroll_payload(self, payload):
        account_id, message = App.get_running_app().db.add_account(
            payload["service"], payload.get("identifiant", ""),
            payload["algo"], payload["keys"])
        if account_id is None:
            self.status.text = message
            self.status.color = STATUS_ERROR
            return

        self.status.text = f"Compte « {payload['service']} » ajouté."
        self.status.color = STATUS_OK
        Clock.schedule_once(lambda *_: setattr(self.manager, "current", "vault"), 0.4)


# ----------------------------------------------------------------------
# Module 4 — ServerVerifier : simulateur de service distant
# ----------------------------------------------------------------------

class VerifierScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.pending_payload = None

        scroll_root = ScrollView()
        root = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(10),
                         size_hint_y=None)
        root.bind(minimum_height=root.setter("height"))

        header = BoxLayout(size_hint=(1, None), height=dp(52), spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14, icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=lambda *_: setattr(self.manager, "current", "vault"))
        header.add_widget(back)
        label = create_label("Simulateur serveur", 18, bold=True, halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        root.add_widget(header)

        root.add_widget(section_title("Enrôlement d'un service simulé"))
        self.field_service = create_input("Nom du service (ex : ENSPM)", height=46)
        self.field_identifiant = create_input("Identifiant du compte", height=46)
        self.spinner_algo = Spinner(
            text="RSA", values=("RSA", "ElGamal", "Merkle-Hellman (Sac à dos)"),
            size_hint=(1, None), height=dp(46), font_size=sp(15))
        root.add_widget(self.field_service)
        root.add_widget(self.field_identifiant)
        root.add_widget(self.spinner_algo)

        self.btn_enroll = create_button("Générer le QR d'enrôlement",
                                        accent=True, icon="qrcode")
        self.btn_enroll.bind(on_release=self.on_enroll)
        root.add_widget(self.btn_enroll)

        self.status_enroll = create_status()
        root.add_widget(self.status_enroll)

        self.qr_slot = BoxLayout(size_hint=(1, None), height=dp(0))
        root.add_widget(self.qr_slot)

        self.btn_push = create_button(
            "Ajouter ce compte au coffre (simulation de scan)",
            icon="plus")
        self.btn_push.bind(on_release=self.on_push_to_vault)
        root.add_widget(self.btn_push)

        root.add_widget(section_title("Vérification d'un code"))
        self.spinner_account = Spinner(text="Aucun compte enrôlé", values=(),
                                       size_hint=(1, None), height=dp(46),
                                       font_size=sp(14))
        root.add_widget(self.spinner_account)

        self.field_code = create_input("Code à 6 chiffres", height=46)
        root.add_widget(self.field_code)

        self.btn_verify = create_button("Vérifier le code", accent=True,
                                        icon="check")
        self.btn_verify.bind(on_release=self.on_verify)
        root.add_widget(self.btn_verify)

        btns = BoxLayout(size_hint=(1, None), height=dp(48), spacing=dp(10))
        self.btn_expired = create_button("Tester un code expiré",
                                         icon="timer")
        self.btn_expired.bind(on_release=self.on_test_expired)
        self.btn_scenarios = create_button("Scénarios de test",
                                           icon="test-tube")
        self.btn_scenarios.bind(on_release=self.on_run_scenarios)
        btns.add_widget(self.btn_expired)
        btns.add_widget(self.btn_scenarios)
        root.add_widget(btns)

        self.lbl_result = create_label("", 17, bold=True)
        self.lbl_result.height = dp(48)
        root.add_widget(self.lbl_result)
        self.lbl_detail = create_label("", 13, color_key="GREY")
        root.add_widget(self.lbl_detail)

        scroll_root.add_widget(root)
        self.add_widget(scroll_root)

    def on_pre_enter(self, *args):
        self.refresh_accounts()

    def refresh_accounts(self):
        accounts = App.get_running_app().db.list_accounts()
        labels = [self._account_label(a) for a in accounts]
        self.spinner_account.values = labels
        self.spinner_account.text = labels[0] if labels else "Aucun compte enrôlé"

    @staticmethod
    def _account_label(account):
        return (f"{account['service']} ({account['identifiant'] or '—'})"
                f" · {ALGO_LABELS[account['algo']]}")

    def _selected_account(self):
        accounts = App.get_running_app().db.list_accounts()
        for account in accounts:
            if self._account_label(account) == self.spinner_account.text:
                return account
        return None

    @staticmethod
    def _algo_from_spinner(text):
        if text.startswith("RSA"):
            return "RSA"
        if text.startswith("ElGamal"):
            return "ELGAMAL"
        return "KNAPSACK"

    # --- Enrôlement (génération de clés + QR) -------------------------

    def on_enroll(self, instance):
        service = self.field_service.text.strip()
        if not service:
            self.status_enroll.text = "Le nom du service est requis."
            self.status_enroll.color = STATUS_ERROR
            return

        algo = self._algo_from_spinner(self.spinner_algo.text)
        identifiant = self.field_identifiant.text.strip()
        self.status_enroll.text = f"Génération des clés {ALGO_LABELS[algo]}…"
        self.status_enroll.color = theme_colors()["GREY"]
        self.btn_enroll.disabled = True
        App.get_running_app().run_async(self._enroll_worker, self._on_enroll_done,
                                        (service, identifiant, algo))

    @staticmethod
    def _enroll_worker(args):
        service, identifiant, algo = args
        keys = otp_engine.generate_keys(algo)
        return qr_bridge.build_enrollment_payload(service, identifiant, algo, keys)

    def _on_enroll_done(self, task):
        self.btn_enroll.disabled = False
        if task.error is not None:
            self.status_enroll.text = f"Échec : {task.error}"
            self.status_enroll.color = STATUS_ERROR
            return

        payload = task.result
        qr_dir = os.path.join(App.get_running_app().user_data_dir, "qr")
        os.makedirs(qr_dir, exist_ok=True)
        filename = f"enrolement_{qr_bridge.safe_filename(payload['service'])}.png"
        qr_path = os.path.join(qr_dir, filename)

        try:
            qr_bridge.encode_payload_png(payload, qr_path)
        except Exception as error:
            self.status_enroll.text = (
                f"QR indisponible ({error}). Utilisez la saisie manuelle.")
            self.status_enroll.color = STATUS_ERROR
            return

        self.pending_payload = payload
        self.qr_slot.clear_widgets()
        self.qr_slot.height = dp(230)
        self.qr_slot.add_widget(AsyncImage(source=qr_path, size_hint=(1, 1),
                                           fit_mode="contain"))
        self.status_enroll.text = f"QR généré : {filename}"
        self.status_enroll.color = STATUS_OK

    def on_push_to_vault(self, instance):
        if self.pending_payload is None:
            self.status_enroll.text = "Générez d'abord un QR d'enrôlement."
            self.status_enroll.color = STATUS_ERROR
            return

        payload = self.pending_payload
        account_id, message = App.get_running_app().db.add_account(
            payload["service"], payload.get("identifiant", ""),
            payload["algo"], payload["keys"])
        if account_id:
            self.status_enroll.text = f"« {payload['service']} » ajouté au coffre."
            self.status_enroll.color = STATUS_OK
            self.qr_slot.clear_widgets()
            self.qr_slot.height = dp(0)
            self.pending_payload = None
            self.refresh_accounts()
        else:
            self.status_enroll.text = message
            self.status_enroll.color = STATUS_ERROR

    # --- Vérification (voie indépendante : contrôle de la preuve) -----

    def on_verify(self, instance):
        self._verify_current()

    def on_test_expired(self, instance):
        account = self._selected_account()
        if account is None:
            self._show_result(False, "Aucun compte enrôlé.", 0.0)
            return
        t_old = otp_engine.time_counter() - 3
        submission = otp_engine.generate_otp(account["algo"],
                                             account["keys"], t=t_old)
        self.field_code.text = submission["otp"]
        verdict = otp_verifier.verify_proof(
            account["algo"], account["keys"], submission["proof"],
            submission["otp"], t_old, t_server=otp_engine.time_counter())
        self._show_verdict(verdict)

    def _verify_current(self):
        account = self._selected_account()
        if account is None:
            self._show_result(False, "Aucun compte enrôlé.", 0.0)
            return
        try:
            t_now = otp_engine.time_counter()
            # Le « client » soumet son code accompagné de sa preuve ;
            # le vérificateur contrôle la preuve par la voie publique
            # (signature ou déchiffrement), sans régénérer le code.
            submission = otp_engine.generate_otp(account["algo"],
                                                 account["keys"], t=t_now)
            verdict = otp_verifier.verify_proof(
                account["algo"], account["keys"], submission["proof"],
                self.field_code.text.strip(), t_now,
                t_server=otp_engine.time_counter())
        except ValueError as error:
            self._show_result(False, f"Clés invalides : {error}", 0.0)
            return
        self._show_verdict(verdict)

    def on_run_scenarios(self, instance):
        account = self._selected_account()
        if account is None:
            self.lbl_result.text = "Scénarios indisponibles"
            self.lbl_result.color = STATUS_ERROR
            self.lbl_detail.text = "Aucun compte enrôlé."
            return

        algo = account["algo"]
        keys = account["keys"]
        t_now = otp_engine.time_counter()
        lines = []

        def record(name, verdict):
            issue = "valide" if verdict["valid"] else "refusé"
            lines.append(f"{name} : {verdict['reason']} ({issue}, "
                         f"{verdict['elapsed_ms']:.2f} ms)")

        # 1. Code correct
        good = otp_engine.generate_otp(algo, keys, t=t_now)
        record("Code correct",
               otp_verifier.verify_proof(algo, keys, good["proof"],
                                         good["otp"], t_now, t_server=t_now))
        # 2. Code incorrect
        wrong = "000000" if good["otp"] != "000000" else "000001"
        record("Code incorrect",
               otp_verifier.verify_proof(algo, keys, good["proof"], wrong,
                                         t_now, t_server=t_now))
        # 3. Code expiré (t-3)
        old = otp_engine.generate_otp(algo, keys, t=t_now - 3)
        record("Code expiré",
               otp_verifier.verify_proof(algo, keys, old["proof"],
                                         old["otp"], t_now - 3,
                                         t_server=t_now))
        # 4. Preuve altérée
        proof = good["proof"]
        if algo == "ELGAMAL":
            bad_proof = (proof[0] + 1, proof[1])
        else:
            bad_proof = proof + 1
        record("Preuve altérée",
               otp_verifier.verify_proof(algo, keys, bad_proof,
                                         good["otp"], t_now,
                                         t_server=t_now))
        # 5. Clé invalide
        broken = dict(keys)
        if algo == "RSA":
            broken["d"] = 3
        elif algo == "ELGAMAL":
            broken["y"] = (broken["y"] + 1) % broken["p"]
        else:
            broken["q"] = 4
        record("Clé invalide",
               otp_verifier.verify_proof(algo, broken, good["proof"],
                                         good["otp"], t_now,
                                         t_server=t_now))
        # 6. Compte inexistant (aucune clé disponible)
        record("Compte inexistant",
               otp_verifier.verify_proof(algo, {}, good["proof"],
                                         good["otp"], t_now,
                                         t_server=t_now))
        # 7. Code déjà utilisé (anti-rejeu)
        record("Code déjà utilisé",
               otp_verifier.verify_proof(algo, keys, good["proof"],
                                         good["otp"], t_now,
                                         t_server=t_now,
                                         used_counters={t_now}))

        self.lbl_result.text = "Scénarios exécutés"
        self.lbl_result.color = STATUS_OK
        self.lbl_detail.text = "\n".join(lines)

    def _show_verdict(self, verdict):
        reason_texts = {
            "CODE_MISMATCH": "Code incorrect",
            "EXPIRED": "Code expiré",
            "INVALID_PROOF": "Preuve invalide",
            "INVALID_PARAMS": "Paramètres incorrects",
            "INVALID_KEYS": "Clé invalide",
            "REPLAYED": "Code déjà utilisé",
        }
        valid = verdict["valid"]
        self.lbl_result.text = ("Authentification réussie" if valid
                                else reason_texts.get(verdict["reason"],
                                                      "Vérification échouée"))
        self.lbl_result.color = STATUS_OK if valid else STATUS_ERROR
        drift = verdict["counter"] - otp_engine.time_counter()
        drift_text = {0: "t", -1: "t-1", 1: "t+1"}.get(drift, f"{drift:+d}")
        algo = ALGO_LABELS.get(verdict["algo"], verdict["algo"])
        self.lbl_detail.text = (
            f"{algo} · fenêtre {drift_text} (t={verdict['counter']}) · "
            f"{verdict['remaining_sec']} s restantes · "
            f"vérification en {verdict['elapsed_ms']:.2f} ms\n"
            f"{verdict['detail']}")

    def _show_result(self, valid, detail, elapsed_ms):
        self.lbl_result.text = ("Authentification réussie" if valid
                                else "Authentification échouée")
        self.lbl_result.color = STATUS_OK if valid else STATUS_ERROR
        self.lbl_detail.text = detail


# ----------------------------------------------------------------------
# Module 5 — BenchAlgorithms : comparaison des temps d'exécution
# ----------------------------------------------------------------------

class BenchBar(BoxLayout):
    """Ligne de mesure : étiquette, barre dorée proportionnelle, valeur."""

    def __init__(self, label_text, value_text, fraction, **kwargs):
        super().__init__(**kwargs)
        self.orientation = "horizontal"
        self.size_hint = (1, None)
        self.height = dp(30)
        self.spacing = dp(8)

        label = create_label(label_text, 13, color_key="GREY",
                             halign="left")
        label.size_hint_x = None
        label.width = dp(160)
        self.add_widget(label)

        bar_widget = Widget(size_hint=(1, 1))

        def paint(widget, *args):
            widget.canvas.clear()
            with widget.canvas:
                Color(0.55, 0.53, 0.48, 0.22)
                RoundedRectangle(pos=widget.pos, size=widget.size,
                                 radius=[dp(6)])
                Color(*accent_color())
                RoundedRectangle(
                    pos=widget.pos,
                    size=(widget.width * max(0.02,
                          min(1.0, fraction)), widget.height),
                    radius=[dp(6)])

        bar_widget.bind(pos=paint, size=paint)
        self.add_widget(bar_widget)

        value = create_label(value_text, 13, bold=True)
        value.size_hint_x = None
        value.width = dp(92)
        self.add_widget(value)


class AlgorithmsScreen(Screen):
    """Comparaison mesurée des trois algorithmes cryptographiques."""

    ALGO_NOTES = {
        "RSA": "Signature du compteur — référence actuelle.",
        "ELGAMAL": "Signature à aléa déterministe — log. discret.",
        "KNAPSACK": "Somme de sous-ensemble — cassé (1982), pédagogique.",
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        scroll_root = ScrollView()
        root = BoxLayout(orientation="vertical", padding=dp(20),
                         spacing=dp(10), size_hint_y=None)
        root.bind(minimum_height=root.setter("height"))

        header = BoxLayout(size_hint=(1, None), height=dp(52),
                           spacing=dp(8))
        back = create_button("Retour", height=48, font_size=14,
                      icon="arrow-left")
        back.size_hint_x = None
        back.width = dp(110)
        back.bind(on_release=lambda *_: setattr(self.manager, "current",
                                                "vault"))
        header.add_widget(back)
        label = create_label("Algorithmes & temps", 18, bold=True,
                             halign="left")
        label.size_hint_x = 1
        header.add_widget(label)
        root.add_widget(header)

        root.add_widget(section_title("Les trois moteurs de LARACRYPT"))
        colors = theme_colors()
        for algo in ("RSA", "ELGAMAL", "KNAPSACK"):
            row = BoxLayout(size_hint=(1, None), height=dp(30),
                            spacing=dp(10))
            glyph_label = Label(text=icons.glyph(icons.algorithm_icon(algo)),
                                font_name=icons.FONT_NAME,
                                font_size=sp(18), color=accent_color(),
                                size_hint=(None, 1), width=dp(28))
            row.add_widget(glyph_label)
            name = create_label(ALGO_LABELS[algo], 14, bold=True,
                                halign="left")
            name.size_hint_x = None
            name.width = dp(130)
            row.add_widget(name)
            note = create_label(self.ALGO_NOTES[algo], 12,
                                color_key="GREY", halign="left")
            note.size_hint_x = 1
            row.add_widget(note)
            root.add_widget(row)

        root.add_widget(section_title("Comparaison mesurée"))
        self.btn_run = create_button("Lancer la comparaison",
                                     accent=True, icon="speedometer")
        self.btn_run.bind(on_release=self.on_run)
        root.add_widget(self.btn_run)

        self.status = create_status()
        root.add_widget(self.status)

        self.results_box = BoxLayout(orientation="vertical",
                                     size_hint_y=None, spacing=dp(6))
        self.results_box.bind(
            minimum_height=self.results_box.setter("height"))
        root.add_widget(self.results_box)

        root.add_widget(create_label(
            "Mesures moyennes sur plusieurs fenêtres de 30 s ; les temps"
            " varient selon l'appareil. La génération des clés ElGamal"
            " (premier sûr) peut prendre plusieurs secondes.",
            12, color_key="GREY", halign="left"))

        scroll_root.add_widget(root)
        self.add_widget(scroll_root)

    def on_pre_enter(self, *args):
        self.results_box.clear_widgets()
        self.status.text = ""

    def on_run(self, instance):
        self.btn_run.disabled = True
        self.status.text = ("Mesure en cours… (la génération des clés "
                            "ElGamal peut prendre plusieurs secondes)")
        self.status.color = theme_colors()["GREY"]
        self.results_box.clear_widgets()
        App.get_running_app().run_async(benchmark.run_all,
                                        self._on_results, 8)

    def _on_results(self, task):
        self.btn_run.disabled = False
        if task.error is not None:
            self.status.text = f"Échec du benchmark : {task.error}"
            self.status.color = STATUS_ERROR
            return

        results = task.result
        iterations = results[0]["iterations"] if results else 0
        self.status.text = (f"Temps moyens mesurés sur "
                            f"{iterations} fenêtres de 30 s")
        self.status.color = STATUS_OK

        maxima = {key: max(row[key] for row in results)
                  for key in ("keygen_ms", "gen_avg_ms", "verify_avg_ms")}

        self.results_box.clear_widgets()
        for row in results:
            algo = row["algo"]
            header = BoxLayout(size_hint=(1, None), height=dp(28),
                               spacing=dp(8))
            glyph_label = Label(
                text=icons.glyph(icons.algorithm_icon(algo)),
                font_name=icons.FONT_NAME, font_size=sp(16),
                color=accent_color(), size_hint=(None, 1),
                width=dp(24))
            header.add_widget(glyph_label)
            name = create_label(
                f"{ALGO_LABELS[algo]} — clés {row['keygen_ms']:.1f} ms",
                14, bold=True, halign="left")
            name.size_hint_x = 1
            header.add_widget(name)
            self.results_box.add_widget(header)

            self.results_box.add_widget(BenchBar(
                "Génération du code",
                f"{row['gen_avg_ms']:.2f} ms",
                row["gen_avg_ms"] / maxima["gen_avg_ms"]))
            self.results_box.add_widget(BenchBar(
                "Vérification indépendante",
                f"{row['verify_avg_ms']:.2f} ms",
                row["verify_avg_ms"] / maxima["verify_avg_ms"]))
            self.results_box.add_widget(BenchBar(
                "Génération des clés",
                f"{row['keygen_ms']:.1f} ms",
                row["keygen_ms"] / maxima["keygen_ms"]))
            self.results_box.add_widget(Label(size_hint=(1, None),
                                              height=dp(10)))


# ----------------------------------------------------------------------
# Application
# ----------------------------------------------------------------------

class LARACRYPTApp(App):
    title = "LARACRYPT"

    def build(self):
        self.executor = ThreadPoolExecutor(max_workers=2)
        self.db = AppDatabase(os.path.join(self.user_data_dir, "laracrypt.db"))
        self._load_settings()
        self._apply_window_theme()

        self.sm = ScreenManager()
        self.sm.add_widget(WelcomeScreen(name="welcome"))
        self.sm.add_widget(RegisterScreen(name="register"))
        self.sm.add_widget(LoginScreen(name="login"))
        self.sm.add_widget(VaultScreen(name="vault"))
        self.sm.add_widget(AddAccountScreen(name="add_account"))
        self.sm.add_widget(ScannerScreen(name="scanner"))
        self.sm.add_widget(VerifierScreen(name="verifier"))
        self.sm.add_widget(AlgorithmsScreen(name="algorithms"))
        self.sm.current = "welcome"

        return self.sm

    def enter_vault(self):
        self.sm.current = "vault"

    # --- Apparence -----------------------------------------------------

    def _settings_file(self):
        return os.path.join(self.user_data_dir, "settings.json")

    def _load_settings(self):
        try:
            with open(self._settings_file(), "r", encoding="utf-8") as handle:
                data = json.load(handle)
            mode = data.get("mode", "clair")
        except Exception:
            mode = "clair"
        _current_theme["mode"] = mode if mode in THEMES else "clair"

    def save_settings(self, patch):
        data = {"mode": _current_theme["mode"]}
        data.update(patch)
        try:
            with open(self._settings_file(), "w", encoding="utf-8") as handle:
                json.dump(data, handle)
        except Exception:
            pass

    def _apply_window_theme(self):
        try:
            Window.clearcolor = theme_colors()["BACKGROUND"]
        except Exception:
            pass

    def rebuild_interface(self):
        current = self.sm.current
        self.sm.clear_widgets()
        self._apply_window_theme()
        self.sm.add_widget(WelcomeScreen(name="welcome"))
        self.sm.add_widget(RegisterScreen(name="register"))
        self.sm.add_widget(LoginScreen(name="login"))
        self.sm.add_widget(VaultScreen(name="vault"))
        self.sm.add_widget(AddAccountScreen(name="add_account"))
        self.sm.add_widget(ScannerScreen(name="scanner"))
        self.sm.add_widget(VerifierScreen(name="verifier"))
        self.sm.add_widget(AlgorithmsScreen(name="algorithms"))
        self.sm.current = current if self.sm.has_screen(current) else "welcome"

    # --- Threads ---------------------------------------------------------

    def run_async(self, function, callback, *args):
        """Exécute function(*args) hors du thread UI, puis callback(task)."""
        task = Task()

        def worker():
            try:
                task.result = function(*args)
            except Exception as error:  # propagé à l'UI via task.error
                task.error = error
            Clock.schedule_once(lambda dt: callback(task), 0)

        self.executor.submit(worker)


if __name__ == "__main__":
    LARACRYPTApp().run()
