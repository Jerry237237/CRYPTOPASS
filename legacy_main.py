import os
import json
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.uix.screenmanager import ScreenManager, Screen, NoTransition
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.image import Image
from kivy.uix.label import Label
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.scrollview import ScrollView
from kivy.metrics import dp
from kivy.graphics import Color, Rectangle, RoundedRectangle
from datetime import datetime

from mobile.services.api_service import ApiService
from shared.totp import hotp, time_counter
from shared.crypto import rsa as rsa_crypto
from shared.crypto import elgamal as elgamal_crypto
from shared.crypto import knapsack as knapsack_crypto


# IDENTITÉ VISUELLE — thèmes claire et sombre, accents multiples.
# Les widgets lisent ces constantes à leur création : le choix du
# thème est donc appliqué au prochain lancement de l'application.
THEMES = {
    "clair": {
        "BACKGROUND": (0.955, 0.965, 0.975, 1),
        "CARD": (1, 1, 1, 1),
        "FIELD": (0.88, 0.90, 0.94, 1),
        "TEXT": (0.13, 0.15, 0.20, 1),
        "GREY": (0.45, 0.50, 0.58, 1),
    },
    "sombre": {
        "BACKGROUND": (0.07, 0.08, 0.11, 1),
        "CARD": (0.12, 0.14, 0.18, 1),
        "FIELD": (0.17, 0.19, 0.24, 1),
        "TEXT": (0.92, 0.93, 0.96, 1),
        "GREY": (0.65, 0.68, 0.74, 1),
    },
}

ACCENTS = {
    "clair": {
        "bleu": (0.24, 0.42, 0.72, 1),
        "violet": (0.48, 0.36, 0.72, 1),
        "vert": (0.18, 0.52, 0.42, 1),
    },
    "sombre": {
        "bleu": (0.45, 0.65, 0.95, 1),
        "violet": (0.72, 0.60, 0.95, 1),
        "vert": (0.45, 0.80, 0.65, 1),
    },
}

# Texte des boutons : blanc sur accent foncé (clair),
# ardoise sur accent clair (sombre)
BUTTON_TEXT = {
    "clair": (1, 1, 1, 1),
    "sombre": (0.07, 0.08, 0.11, 1),
}

BACKGROUND = THEMES["clair"]["BACKGROUND"]
CARD = THEMES["clair"]["CARD"]
FIELD = THEMES["clair"]["FIELD"]
TEXT = THEMES["clair"]["TEXT"]
GREY = THEMES["clair"]["GREY"]
BLUE = ACCENTS["clair"]["bleu"]
BUTTON_TEXT_COLOR = BUTTON_TEXT["clair"]


def apply_theme(mode="clair", accent="bleu"):
    """Applique un thème et une couleur d'accent (au prochain lancement)."""

    global BACKGROUND, CARD, FIELD, TEXT, GREY, BLUE, BUTTON_TEXT_COLOR

    theme = THEMES.get(mode, THEMES["clair"])
    mode_key = mode if mode in THEMES else "clair"
    accent_key = accent if accent in ACCENTS.get(mode_key, {}) else "bleu"

    BACKGROUND = theme["BACKGROUND"]
    CARD = theme["CARD"]
    FIELD = theme["FIELD"]
    TEXT = theme["TEXT"]
    GREY = theme["GREY"]
    BLUE = ACCENTS[mode_key][accent_key]
    BUTTON_TEXT_COLOR = BUTTON_TEXT[mode_key]


def create_button(text, height=55, font_size=16):
    button = Button(
        text=f"[b]{text}[/b]",
        markup=True,
        font_size=f"{font_size}sp",
        color=BUTTON_TEXT_COLOR,
        background_normal="",
        background_color=(0, 0, 0, 0),
        size_hint=(1, None),
        height=dp(height)
    )

    # Fond doré à coins arrondis
    with button.canvas.before:
        Color(rgba=BLUE)
        button._bg_rect = RoundedRectangle(
            pos=button.pos,
            size=button.size,
            radius=[dp(14)]
        )

    button.bind(
        pos=lambda *args: setattr(button._bg_rect, "pos", button.pos),
        size=lambda *args: setattr(button._bg_rect, "size", button.size),
        disabled=lambda *args: setattr(
            button, "opacity", 0.5 if button.disabled else 1
        )
    )

    return button


def create_input(hint, password=False):
    return TextInput(
        hint_text=hint,
        password=password,
        multiline=False,
        font_size="15sp",
        size_hint=(1, None),
        height=dp(52),
        padding=[dp(12), dp(15)],
        background_normal="",
        background_active="",
        background_color=FIELD,
        foreground_color=TEXT,
        hint_text_color=GREY,
        cursor_color=BLUE
    )


def create_status():
    return Label(
        text="",
        font_size="13sp",
        color=BLUE,
        size_hint=(1, None),
        height=dp(48)
    )


# ÉCRAN 1 : ACCUEIL
class HomeScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=[dp(25), dp(35), dp(25), dp(35)],
            spacing=dp(20)
        )

        layout.add_widget(Image(
            source="mobile/assets/logo_laracrypt.jpg",
            size_hint=(1, 0.55),
            fit_mode="contain"
        ))

        layout.add_widget(Label(
            text="[b]LARACRYPT[/b]",
            markup=True,
            font_size="30sp",
            color=BLUE,
            size_hint=(1, 0.12)
        ))

        layout.add_widget(Label(
            text="La sécurité numérique, repensée.",
            font_size="15sp",
            color=TEXT,
            size_hint=(1, 0.10)
        ))

        layout.add_widget(BoxLayout())

        button = create_button("COMMENCER")
        button.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "welcome")
        )
        layout.add_widget(button)

        layout.add_widget(Label(
            text="LARACRYPT DIGITAL SECURITY",
            font_size="10sp",
            color=GREY,
            size_hint=(1, 0.10)
        ))

        self.add_widget(layout)


# ÉCRAN 2 : BIENVENUE
class WelcomeScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=[dp(25), dp(35), dp(25), dp(35)],
            spacing=dp(22)
        )

        layout.add_widget(Image(
            source="mobile/assets/logo_laracrypt.jpg",
            size_hint=(1, 0.42),
            fit_mode="contain"
        ))

        layout.add_widget(Label(
            text="[b]BIENVENUE[/b]",
            markup=True,
            font_size="26sp",
            color=BLUE,
            size_hint=(1, 0.12)
        ))

        layout.add_widget(Label(
            text="Votre sécurité, votre identité numérique.",
            font_size="15sp",
            color=TEXT,
            size_hint=(1, 0.12)
        ))

        layout.add_widget(BoxLayout())

        login = create_button("SE CONNECTER")
        login.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "login")
        )
        layout.add_widget(login)

        register = Button(
            text="[b]CRÉER UN COMPTE[/b]",
            markup=True,
            font_size="16sp",
            color=BLUE,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(55)
        )
        register.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "register")
        )
        layout.add_widget(register)

        back = Button(
            text="RETOUR",
            font_size="13sp",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(40)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "home")
        )
        layout.add_widget(back)

        self.add_widget(layout)


# ÉCRAN 3 : CRÉATION DE COMPTE
class RegisterScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=[dp(25), dp(25), dp(25), dp(25)],
            spacing=dp(13)
        )

        layout.add_widget(Label(
            text="[b]CRÉER UN COMPTE[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE,
            size_hint=(1, 0.14)
        ))

        layout.add_widget(Label(
            text="Rejoignez l'univers LARACRYPT",
            font_size="14sp",
            color=TEXT,
            size_hint=(1, 0.08)
        ))

        self.username = create_input("Nom d'utilisateur")
        layout.add_widget(self.username)

        self.email = create_input("Adresse e-mail")
        layout.add_widget(self.email)

        self.password = create_input("Mot de passe", password=True)
        layout.add_widget(self.password)

        self.confirm_password = create_input(
            "Confirmer le mot de passe",
            password=True
        )
        layout.add_widget(self.confirm_password)

        self.status = create_status()
        layout.add_widget(self.status)

        self.create_button = create_button("S'INSCRIRE")
        self.create_button.bind(on_release=self.create_account)
        layout.add_widget(self.create_button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "welcome")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def create_account(self, instance):

        username = self.username.text.strip()
        email = self.email.text.strip()
        password = self.password.text
        confirmation = self.confirm_password.text

        if not username or not email or not password or not confirmation:
            self.status.text = "Tous les champs sont obligatoires."
            return

        if len(username) < 3:
            self.status.text = "3 caractères minimum pour le nom."
            return

        if "@" not in email or "." not in email.split("@")[-1]:
            self.status.text = "Adresse e-mail invalide."
            return

        if len(password) < 8:
            self.status.text = "8 caractères minimum pour le mot de passe."
            return

        if password != confirmation:
            self.status.text = "Les mots de passe ne correspondent pas."
            return

        self.create_button.disabled = True
        self.status.text = "Création du compte en cours..."

        app = App.get_running_app()

        app.run_async(
            lambda: app.api.register(username, email, password),
            self.on_register_result
        )

    def on_register_result(self, future):

        self.create_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur inattendue est survenue."
            return

        if success:
            self.status.text = "Compte créé avec succès !"

            self.password.text = ""
            self.confirm_password.text = ""

            login_screen = self.manager.get_screen("login")
            login_screen.identifier.text = self.username.text.strip()

            self.manager.current = "login"

        else:
            self.status.text = str(result)


# ÉCRAN 4 : CONNEXION
class LoginScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(15)
        )

        layout.add_widget(Label(
            text="[b]SE CONNECTER[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE
        ))

        self.identifier = create_input("Nom d'utilisateur ou e-mail")
        layout.add_widget(self.identifier)

        self.password = create_input("Mot de passe", password=True)
        layout.add_widget(self.password)

        self.status = create_status()
        layout.add_widget(self.status)

        self.login_button = create_button("SE CONNECTER")
        self.login_button.bind(on_release=self.login)
        layout.add_widget(self.login_button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "welcome")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def login(self, instance):

        identifier = self.identifier.text.strip()
        password = self.password.text

        if not identifier or not password:
            self.status.text = "Remplissez tous les champs."
            return

        self.login_button.disabled = True
        self.status.text = "Connexion en cours..."

        app = App.get_running_app()

        app.run_async(
            lambda: app.api.login(identifier, password),
            self.on_login_result
        )

    def on_login_result(self, future):

        self.login_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur inattendue est survenue."
            return

        if success:
            # Deuxième étape : le serveur exige un code OTP
            if result.get("2fa_required"):
                pre_auth_token = result.get("pre_auth_token")

                if not pre_auth_token:
                    self.status.text = "Réponse du serveur invalide."
                    return

                self.password.text = ""

                otp_screen = self.manager.get_screen("otp_login")
                otp_screen.prepare(
                    pre_auth_token,
                    self.identifier.text.strip(),
                    result.get("user", {})
                )
                self.manager.current = "otp_login"
                return

            token = result.get("access_token")
            user = result.get("user", {})

            if not token or not user.get("id"):
                self.status.text = "Réponse du serveur invalide."
                return

            app = App.get_running_app()

            try:
                app.save_session(token, user)
            except OSError:
                self.status.text = "Impossible de sauvegarder la session."
                return

            self.password.text = ""
            app.show_dashboard(user)

        else:
            error_message = str(result)

            if ("429" in error_message or "Rate limit exceeded" in error_message or "Trop de tentatives" in error_message):
                self.status.text = (
                    "Trop de tentatives de connexion.\n"
                    "Veuillez patienter 3 minutes avant de réessayer."
                )

            elif "401" in error_message or "incorrect" in error_message.lower():
                self.status.text = "Identifiant ou mot de passe incorrect."

            elif "403" in error_message:
                self.status.text = "Votre compte est désactivé."

            elif "inaccessible" in error_message.lower():
                self.status.text = "Serveur inaccessible. Réessayez plus tard."

            else:
                self.status.text = "Une erreur est survenue. Réessayez."

# ÉCRAN 6 : VÉRIFICATION OTP (deuxième étape de connexion)
class OtpLoginScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        self.pre_auth_token = None
        self.totp_secret = None
        self.last_code_counter = None
        self._clock_event = None

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(15)
        )

        layout.add_widget(Label(
            text="[b]VÉRIFICATION OTP[/b]",
            markup=True,
            font_size="23sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Saisissez le code à 6 chiffres\nde votre authentificateur.",
            font_size="14sp",
            color=TEXT,
            halign="center"
        ))

        # Générateur local : rôle "authentificateur" de l'application
        self.generated_code_label = Label(
            text="",
            font_size="34sp",
            color=BLUE,
            bold=True
        )
        layout.add_widget(self.generated_code_label)

        self.countdown_label = Label(
            text="",
            font_size="13sp",
            color=GREY
        )
        layout.add_widget(self.countdown_label)

        self.code_input = create_input("Code à 6 chiffres")
        layout.add_widget(self.code_input)

        self.status = create_status()
        layout.add_widget(self.status)

        self.verify_button = create_button("VÉRIFIER")
        self.verify_button.bind(on_release=self.verify_code)
        layout.add_widget(self.verify_button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(on_release=lambda instance: setattr(self.manager, "current", "login"))
        layout.add_widget(back)

        self.add_widget(layout)

    def prepare(self, pre_auth_token, identifier, user=None):
        self.pre_auth_token = pre_auth_token
        self.code_input.text = ""
        self.status.text = ""
        self.last_code_counter = None

        app = App.get_running_app()

        # Le secret peut être mémorisé sous le nom d'utilisateur
        # ou l'e-mail : on essaie les deux, plus l'identifiant saisi.
        user = user or {}
        candidates = [
            user.get("username"),
            user.get("email"),
            identifier,
        ]

        self.totp_secret = None

        for candidate in candidates:
            if candidate:
                self.totp_secret = app.load_totp_secret(candidate)

                if self.totp_secret:
                    break

        if not self.totp_secret:
            self.generated_code_label.text = ""
            self.countdown_label.text = ""

        if self._clock_event is None:
            self._clock_event = Clock.schedule_interval(self.tick, 0.5)

        self.tick(0)

    def tick(self, dt):
        """Actualise le code affiché et le compte à rebours (30 secondes)."""

        if not self.totp_secret:
            return

        now = time.time()
        counter = time_counter(now)
        remaining = 30 - int(now % 30)

        if counter != self.last_code_counter:
            self.last_code_counter = counter
            self.generated_code_label.text = hotp(self.totp_secret, counter)

        self.countdown_label.text = f"Nouveau code dans {remaining} s"

    def on_leave(self, *args):
        if self._clock_event is not None:
            self._clock_event.cancel()
            self._clock_event = None

    def verify_code(self, instance):
        code = self.code_input.text.strip()

        if len(code) != 6 or not code.isdigit():
            self.status.text = "Le code doit contenir 6 chiffres."
            return

        if not self.pre_auth_token:
            self.status.text = "Vérification expirée. Reconnectez-vous."
            return

        self.verify_button.disabled = True
        self.status.text = "Vérification en cours..."

        app = App.get_running_app()

        app.run_async(
            lambda: app.api.totp_login(self.pre_auth_token, code),
            self.on_verify_result
        )

    def on_verify_result(self, future):
        self.verify_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur inattendue est survenue."
            return

        if not success:
            self.status.text = str(result)
            self.code_input.text = ""
            return

        token = result.get("access_token")
        user = result.get("user", {})

        if not token or not user.get("id"):
            self.status.text = "Réponse du serveur invalide."
            return

        app = App.get_running_app()

        try:
            app.save_session(token, user)
        except OSError:
            self.status.text = "Impossible de sauvegarder la session."
            return

        self.code_input.text = ""
        app.show_dashboard(user)


# ÉCRAN 7 : CONFIGURATION DE LA DOUBLE AUTHENTIFICATION
class TotpSetupScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        self.secret = None
        self.last_code_counter = None
        self._clock_event = None

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(15)
        )

        layout.add_widget(Label(
            text="[b]DOUBLE AUTHENTIFICATION[/b]",
            markup=True,
            font_size="22sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Activez un second facteur : un code OTP\nrenouvelé toutes les 30 secondes.",
            font_size="14sp",
            color=TEXT,
            halign="center"
        ))

        self.secret_label = Label(
            text="",
            font_size="17sp",
            color=BLUE,
            halign="center"
        )
        layout.add_widget(self.secret_label)

        self.uri_label = Label(
            text="",
            font_size="10sp",
            color=GREY,
            halign="center"
        )
        layout.add_widget(self.uri_label)

        # Générateur local : le code à saisir pour confirmer l'activation
        self.generated_code_label = Label(
            text="",
            font_size="30sp",
            color=BLUE,
            bold=True
        )
        layout.add_widget(self.generated_code_label)

        self.countdown_label = Label(
            text="",
            font_size="13sp",
            color=GREY
        )
        layout.add_widget(self.countdown_label)

        self.code_input = create_input("Code à 6 chiffres")
        layout.add_widget(self.code_input)

        self.status = create_status()
        layout.add_widget(self.status)

        self.activate_button = create_button("CONFIRMER AVEC LE CODE")
        self.activate_button.bind(on_release=self.confirm)
        layout.add_widget(self.activate_button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(on_release=lambda instance: setattr(self.manager, "current", "dashboard"))
        layout.add_widget(back)

        self.add_widget(layout)

    def prepare(self):
        self.secret = None
        self.secret_label.text = ""
        self.uri_label.text = ""
        self.code_input.text = ""
        self.status.text = "Génération du secret en cours..."

        app = App.get_running_app()
        token = app.load_session()

        if not token:
            self.status.text = "Session expirée. Reconnectez-vous."
            return

        app.run_async(
            lambda: app.api.totp_setup(token),
            self.on_setup_result
        )

    def on_setup_result(self, future):
        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur inattendue est survenue."
            return

        if not success:
            self.status.text = str(result)
            return

        self.secret = result.get("secret")
        self.secret_label.text = f"Secret : {self.secret}"
        self.uri_label.text = result.get("otpauth_uri", "")
        self.status.text = "Saisissez le code généré pour confirmer."

        self.last_code_counter = None

        if self._clock_event is None:
            self._clock_event = Clock.schedule_interval(self.tick, 0.5)

        self.tick(0)

    def tick(self, dt):
        """Affiche le code courant du nouveau secret et le compte à rebours."""

        if not self.secret:
            return

        now = time.time()
        counter = time_counter(now)
        remaining = 30 - int(now % 30)

        if counter != self.last_code_counter:
            self.last_code_counter = counter
            self.generated_code_label.text = hotp(self.secret, counter)

        self.countdown_label.text = f"Nouveau code dans {remaining} s"

    def on_leave(self, *args):
        if self._clock_event is not None:
            self._clock_event.cancel()
            self._clock_event = None

    def confirm(self, instance):
        if not self.secret:
            self.status.text = "Générez d'abord le secret."
            return

        code = self.code_input.text.strip()

        if len(code) != 6 or not code.isdigit():
            self.status.text = "Le code doit contenir 6 chiffres."
            return

        self.activate_button.disabled = True
        self.status.text = "Vérification en cours..."

        app = App.get_running_app()
        token = app.load_session()

        if not token:
            self.status.text = "Session expirée. Reconnectez-vous."
            self.activate_button.disabled = False
            return

        app.run_async(
            lambda: app.api.totp_activate(token, code),
            self.on_activate_result
        )

    def on_activate_result(self, future):
        self.activate_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur inattendue est survenue."
            return

        if not success:
            self.status.text = str(result)
            return

        app = App.get_running_app()

        if app.current_user:
            # Mémoriser le secret sous le nom d'utilisateur ET l'e-mail,
            # pour que la génération locale fonctionne quel que soit
            # l'identifiant utilisé à la connexion.
            for key in (
                app.current_user.get("username"),
                app.current_user.get("email"),
            ):
                if key:
                    try:
                        app.save_totp_secret(key, self.secret)
                    except OSError:
                        self.status.text = (
                            "2FA activée, mais secret non mémorisé sur l'appareil."
                        )
                        return

        self.code_input.text = ""
        self.status.text = "Double authentification activée."

        dashboard = self.manager.get_screen("dashboard")
        dashboard.totp_label.text = "Double authentification : activée"


# ÉCRAN 8 : SÉLECTION DES MÉTHODES CRYPTOGRAPHIQUES
class CryptoHubScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(15)
        )

        layout.add_widget(Label(
            text="[b]MODULES CRYPTOGRAPHIQUES[/b]",
            markup=True,
            font_size="21sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Étude et démonstration des trois\nméthodes imposées par le sujet.",
            font_size="14sp",
            color=TEXT,
            halign="center"
        ))

        layout.add_widget(BoxLayout())

        for label, screen_name in [
            ("RSA : DÉFI-RÉPONSE", "rsa"),
            ("ELGAMAL : CHIFFREMENT", "elgamal"),
            ("SAC À DOS : EXPÉRIMENTAL", "knapsack"),
            ("RÉSULTATS & COMPARAISON", "comparison"),
        ]:
            button = create_button(label)
            button.bind(
                on_release=lambda instance, target=screen_name:
                setattr(self.manager, "current", target)
            )
            layout.add_widget(button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "dashboard")
        )
        layout.add_widget(back)

        self.add_widget(layout)


def create_detail_label():
    """Étiquette multi-lignes pour les résultats techniques."""
    return Label(
        text="",
        font_size="12sp",
        color=TEXT,
        halign="left",
        valign="top",
        size_hint=(1, None),
        height=dp(150)
    )


def create_card(height):
    """Carte de résultats : panneau sombre arrondi visuellement
    (fond gris foncé) pour présenter les valeurs de démonstration."""
    card = BoxLayout(
        orientation="vertical",
        padding=dp(15),
        spacing=dp(10),
        size_hint=(1, None),
        height=height
    )

    with card.canvas.before:
        Color(rgba=CARD)
        card._bg_rect = RoundedRectangle(
            pos=card.pos,
            size=card.size,
            radius=[dp(14)]
        )

    card.bind(
        pos=lambda *args: setattr(card._bg_rect, "pos", card.pos),
        size=lambda *args: setattr(card._bg_rect, "size", card.size)
    )

    return card


# ÉCRAN 9 : RSA — DÉFI-RÉPONSE
class RsaScreen(Screen):

    # Exigence du projet : clé RSA de 4096 bits.
    # La génération est coûteuse en Python pur (18 s mesurés sur PC,
    # plus sur téléphone) mais n'a lieu qu'une fois : la clé privée
    # est ensuite mise en cache sur l'appareil.
    KEY_BITS = 4096

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(12)
        )

        layout.add_widget(Label(
            text="[b]RSA[/b]",
            markup=True,
            font_size="26sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Signature d'un défi : prouve la possession\nde la clé privée, sans la transmettre.",
            font_size="13sp",
            color=TEXT,
            halign="center"
        ))

        self.key_button = create_button("GÉNÉRER & ENREGISTRER MA CLÉ")
        self.key_button.bind(on_release=self.generate_key)
        layout.add_widget(self.key_button)

        self.challenge_button = create_button("TESTER LE DÉFI-RÉPONSE")
        self.challenge_button.bind(on_release=self.run_challenge)
        layout.add_widget(self.challenge_button)

        self.status = create_status()
        layout.add_widget(self.status)

        details_card = create_card(height=dp(160))
        layout.add_widget(details_card)

        self.details = Label(
            text="",
            font_size="12sp",
            color=TEXT,
            halign="left",
            valign="top"
        )
        details_card.add_widget(self.details)

        layout.add_widget(BoxLayout())

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "crypto_hub")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def generate_key(self, instance):
        self.key_button.disabled = True
        self.status.text = (
            f"Génération de la clé {self.KEY_BITS} bits...\n"
            "Peut prendre plusieurs dizaines de secondes."
        )
        self.details.text = ""

        app = App.get_running_app()

        def flow():
            t0 = time.time()
            keypair = rsa_crypto.generate_keypair(bits=self.KEY_BITS)

            return keypair, time.time() - t0

        app.run_async(flow, self.on_key_generated)

    def on_key_generated(self, future):
        self.key_button.disabled = False

        try:
            keypair, keygen_seconds = future.result()
        except Exception:
            self.status.text = "Erreur pendant la génération."
            return

        app = App.get_running_app()
        token = app.load_session()

        if not token:
            self.status.text = "Session expirée. Reconnectez-vous."
            return

        self.status.text = (
            f"Clé {keypair['n'].bit_length()} bits générée en "
            f"{keygen_seconds:.1f} s. Enregistrement de la clé publique..."
        )

        self._pending_keypair = keypair

        app.run_async(
            lambda: app.api.rsa_register(token, keypair["n"], keypair["e"]),
            self.on_key_registered
        )

    def on_key_registered(self, future):
        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Erreur pendant l'enregistrement."
            return

        if not success:
            self.status.text = str(result)
            return

        app = App.get_running_app()
        username = app.current_user.get("username") if app.current_user else None

        if not username:
            self.status.text = "Utilisateur inconnu."
            return

        try:
            app.save_rsa_private(username, self._pending_keypair)
        except OSError:
            self.status.text = "Clé privée non mémorisée sur l'appareil."
            return

        self.status.text = "Clé privée conservée sur l'appareil.\nClé publique enregistrée sur le serveur."

    def run_challenge(self, instance):
        app = App.get_running_app()
        token = app.load_session()
        username = app.current_user.get("username") if app.current_user else None

        if not token or not username:
            self.status.text = "Session expirée. Reconnectez-vous."
            return

        keypair = app.load_rsa_private(username)

        if not keypair:
            self.status.text = "Générez d'abord votre clé RSA."
            return

        if keypair["n"].bit_length() < self.KEY_BITS:
            self.status.text = (
                f"Votre clé fait {keypair['n'].bit_length()} bits.\n"
                f"Régénérez-la en {self.KEY_BITS} bits avec le bouton ci-dessus."
            )
            return

        self.challenge_button.disabled = True
        self.status.text = "Défi-réponse en cours..."
        self.details.text = ""

        def flow():
            t0 = time.time()
            ok, challenge = app.api.rsa_challenge(token)

            if not ok:
                return False, str(challenge)
            t_request = time.time() - t0

            nonce = challenge["nonce"].encode("ascii")

            t0 = time.time()
            signature = rsa_crypto.sign(nonce, keypair)
            t_sign = time.time() - t0

            t0 = time.time()
            ok, result = app.api.rsa_verify_challenge(token, signature)
            t_verify = time.time() - t0

            if not ok:
                return False, str(result)

            return True, {
                "nonce": challenge["nonce"],
                "taille_signature": f"{signature.bit_length()} bits",
                "temps_demande_défi": f"{t_request * 1000:.0f} ms",
                "temps_signature": f"{t_sign * 1000:.1f} ms",
                "temps_vérification": f"{t_verify * 1000:.0f} ms",
                "verdict": "POSSESSION DE LA CLÉ PRIVÉE PROUVÉE",
            }

        app.run_async(flow, self.on_challenge_result)

    def on_challenge_result(self, future):
        self.challenge_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Erreur pendant le défi-réponse."
            return

        if not success:
            self.status.text = str(result)
            return

        self.status.text = "Défi-réponse RSA validé."

        nonce = result.pop("nonce", "")
        display = result.pop("verdict", "")

        lines = [f"Nonce : {nonce[:24]}...{nonce[-8:]}"]
        lines += [f"{key} : {value}" for key, value in result.items()]

        self.details.text = "\n".join(lines)
        self.status.text = display


# ÉCRAN 10 : ELGAMAL — CHIFFREMENT
class ElGamalScreen(Screen):

    # Paramètres de démonstration réduits : la recherche d'un premier
    # sûr est coûteuse en Python pur (18 s pour 512 bits mesurés).
    # La paire est mise en cache sur l'appareil après la première
    # génération. L'ElGamal utilisé par le serveur est distinct.
    DEMO_BITS = 256

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(12)
        )

        layout.add_widget(Label(
            text="[b]ELGAMAL[/b]",
            markup=True,
            font_size="26sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Chiffrement probabiliste sur groupe cyclique.\n"
                 "Rôle dans LARACRYPT : protection du secret TOTP\nau repos, côté serveur.",
            font_size="13sp",
            color=TEXT,
            halign="center"
        ))

        self.message_input = create_input("Message court à chiffrer")
        self.message_input.text = "LARACRYPT"
        layout.add_widget(self.message_input)

        self.demo_button = create_button("DÉMONSTRATION CHIFFRER / DÉCHIFFRER")
        self.demo_button.bind(on_release=self.run_demo)
        layout.add_widget(self.demo_button)

        self.status = create_status()
        layout.add_widget(self.status)

        details_card = create_card(height=dp(200))
        layout.add_widget(details_card)

        self.details = Label(
            text="",
            font_size="12sp",
            color=TEXT,
            halign="left",
            valign="top"
        )
        details_card.add_widget(self.details)

        layout.add_widget(BoxLayout())

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "crypto_hub")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def run_demo(self, instance):
        message = self.message_input.text.strip()

        if not message:
            self.status.text = "Saisissez un message court."
            return

        message_bytes = message.encode("utf-8")

        if len(message_bytes) > 63:
            self.status.text = "Message trop long pour la démonstration (63 octets max)."
            return

        self.demo_button.disabled = True
        self.status.text = "Démonstration en cours..."
        self.details.text = ""

        def flow():
            app = App.get_running_app()
            keypair = app.load_elgamal_demo_keypair()

            if keypair is None:
                t0 = time.time()
                keypair = elgamal_crypto.generate_keypair(bits=self.DEMO_BITS)
                t_keygen = time.time() - t0
                t_keygen_text = f"{t_keygen * 1000:.0f} ms (générée)"
                app.save_elgamal_demo_keypair(keypair)
            else:
                t_keygen_text = "paire en cache"

            pub = elgamal_crypto.public_key(keypair)

            t0 = time.time()
            ciphertext = elgamal_crypto.encrypt_bytes(message_bytes, pub)
            t_encrypt = time.time() - t0

            t0 = time.time()
            decrypted = elgamal_crypto.decrypt_bytes(ciphertext, keypair, len(message_bytes))
            t_decrypt = time.time() - t0

            return True, {
                "message": message,
                "p_bits": pub["p"].bit_length(),
                "c1": str(ciphertext[0]),
                "c2": str(ciphertext[1]),
                "dechiffre": decrypted.decode("utf-8", errors="replace"),
                "identique": decrypted == message_bytes,
                "t_keygen": t_keygen_text,
                "t_chiffrement": f"{t_encrypt * 1000:.1f} ms",
                "t_dechiffrement": f"{t_decrypt * 1000:.1f} ms",
            }

        app = App.get_running_app()
        app.run_async(flow, self.on_demo_result)

    def on_demo_result(self, future):
        self.demo_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Erreur pendant la démonstration."
            return

        if not success:
            self.status.text = str(result)
            return

        c1 = result.pop("c1")
        c2 = result.pop("c2")
        identical = result.pop("identique")

        lines = [f"{key} : {value}" for key, value in result.items()]
        lines.insert(2, f"c1 : {c1[:28]}...")
        lines.insert(3, f"c2 : {c2[:28]}...")

        self.details.text = "\n".join(lines)

        self.status.text = (
            "Déchiffrement identique au message d'origine."
            if identical else
            "ÉCHEC : le déchiffrement diffère."
        )


# ÉCRAN 11 : SAC À DOS — EXPÉRIMENTAL
class KnapsackScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(12)
        )

        layout.add_widget(Label(
            text="[b]SAC À DOS[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE
        ))

        self.warning = Label(
            text=(
                "ATTENTION : système CRYPTANALYSÉ\n"
                "(Shamir 1982 ; Lagarias-Odlyzko 1983).\n"
                "Démonstration pédagogique uniquement,\n"
                "jamais utilisé pour l'authentification."
            ),
            font_size="12sp",
            color=(0.75, 0.32, 0.30, 1),
            halign="center"
        )
        layout.add_widget(self.warning)

        self.message_input = create_input("Texte court à chiffrer")
        self.message_input.text = "ETUDE"
        layout.add_widget(self.message_input)

        self.demo_button = create_button("CHIFFRER PUIS DÉCHIFFRER")
        self.demo_button.bind(on_release=self.run_demo)
        layout.add_widget(self.demo_button)

        self.status = create_status()
        layout.add_widget(self.status)

        self.details = create_detail_label()
        layout.add_widget(self.details)

        layout.add_widget(BoxLayout())

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "crypto_hub")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def run_demo(self, instance):
        message = self.message_input.text.strip()

        if not message:
            self.status.text = "Saisissez un texte court."
            return

        message_bytes = message.encode("utf-8")

        if len(message_bytes) > 16:
            self.status.text = "Texte trop long pour la démonstration (16 octets max)."
            return

        self.demo_button.disabled = True
        self.status.text = "Démonstration en cours..."
        self.details.text = ""

        def flow():
            t0 = time.time()
            keypair = knapsack_crypto.generate_keypair(length=128, growth_bits=16)
            t_keygen = time.time() - t0

            pub = knapsack_crypto.public_key(keypair)

            t0 = time.time()
            ciphertexts, useful_bits = knapsack_crypto.encrypt_bytes(message_bytes, pub)
            t_encrypt = time.time() - t0

            t0 = time.time()
            decrypted = knapsack_crypto.decrypt_bytes(ciphertexts, useful_bits, keypair)
            t_decrypt = time.time() - t0

            return True, {
                "texte": message,
                "blocs": len(ciphertexts),
                "premier_chiffre": str(ciphertexts[0]),
                "dechiffre": decrypted.decode("utf-8", errors="replace"),
                "identique": decrypted == message_bytes,
                "t_keygen": f"{t_keygen * 1000:.1f} ms",
                "t_chiffrement": f"{t_encrypt * 1000:.1f} ms",
                "t_dechiffrement": f"{t_decrypt * 1000:.1f} ms",
            }

        app = App.get_running_app()
        app.run_async(flow, self.on_demo_result)

    def on_demo_result(self, future):
        self.demo_button.disabled = False

        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Erreur pendant la démonstration."
            return

        if not success:
            self.status.text = str(result)
            return

        first_cipher = result.pop("premier_chiffre")
        identical = result.pop("identique")

        lines = [f"{key} : {value}" for key, value in result.items()]
        lines.insert(2, f"bloc[0] : {first_cipher[:28]}...")

        self.details.text = "\n".join(lines)

        self.status.text = (
            "Déchiffrement identique au texte d'origine."
            if identical else
            "ÉCHEC : le déchiffrement diffère."
        )


# ÉCRAN 12 : RÉSULTATS ET COMPARAISON
class ComparisonScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(14)
        )

        layout.add_widget(Label(
            text="[b]COMPARAISON DES MÉTHODES[/b]",
            markup=True,
            font_size="21sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text=(
                "RSA\n"
                "  Rôle : signature, défi-réponse\n"
                "  Standard éprouvé (avec remplissage)\n\n"
                "ELGAMAL\n"
                "  Rôle : chiffrement du secret TOTP au repos\n"
                "  Probabiliste, double la taille des données\n\n"
                "SAC À DOS\n"
                "  Rôle : étude expérimentale uniquement\n"
                "  Cryptanalysé (Shamir 1982, Lagarias-Odlyzko 1983)"
            ),
            font_size="13sp",
            color=TEXT,
            halign="left"
        ))

        layout.add_widget(Label(
            text=(
                "Les temps de génération, signature, chiffrement\n"
                "et déchiffrement affichés dans chaque module\n"
                "sont mesurés sur cet appareil et alimentent\n"
                "l'étude comparative de l'article scientifique."
            ),
            font_size="12sp",
            color=GREY,
            halign="center"
        ))

        layout.add_widget(BoxLayout())

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "crypto_hub")
        )
        layout.add_widget(back)

        self.add_widget(layout)


# ÉCRAN 13 : HISTORIQUE DES AUTHENTIFICATIONS
class HistoryScreen(Screen):

    METHOD_LABELS = {
        "mot_de_passe": "Mot de passe",
        "totp": "OTP (double authentification)",
        "rsa": "RSA (défi-réponse)",
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(12)
        )

        layout.add_widget(Label(
            text="[b]HISTORIQUE[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE
        ))

        layout.add_widget(Label(
            text="Vos dernières authentifications.",
            font_size="13sp",
            color=GREY,
            halign="center"
        ))

        card = create_card(height=dp(300))
        layout.add_widget(card)

        scroll = ScrollView(size_hint=(1, None), height=dp(270))
        card.add_widget(scroll)

        self.events_label = Label(
            text="",
            font_size="12sp",
            color=TEXT,
            halign="left",
            valign="top",
            size_hint=(1, None),
            text_size=(dp(320), None)
        )
        self.events_label.bind(
            texture_size=lambda *args: setattr(
                self.events_label,
                "height",
                self.events_label.texture_size[1]
            )
        )
        scroll.add_widget(self.events_label)

        self.status = create_status()
        layout.add_widget(self.status)

        refresh_button = create_button("ACTUALISER", height=48)
        refresh_button.bind(on_release=self.refresh)
        layout.add_widget(refresh_button)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "dashboard")
        )
        layout.add_widget(back)

        self.add_widget(layout)

    def on_pre_enter(self, *args):
        self.refresh()

    @staticmethod
    def format_date(iso_date):
        try:
            return datetime.fromisoformat(iso_date).strftime(
                "%d/%m/%Y %H:%M:%S"
            )
        except ValueError:
            return iso_date

    def refresh(self, instance=None):
        app = App.get_running_app()
        token = app.load_session()

        if not token:
            self.status.text = "Session expirée. Reconnectez-vous."
            return

        self.status.text = "Chargement..."

        app.run_async(
            lambda: app.api.get_history(token),
            self.on_history_result
        )

    def on_history_result(self, future):
        try:
            success, result = future.result()
        except Exception:
            self.status.text = "Une erreur est survenue."
            return

        if not success:
            self.status.text = str(result)
            return

        events = result.get("events", [])

        if not events:
            self.events_label.text = "Aucun événement enregistré."
            self.status.text = ""
            return

        lines = []

        for event in events:
            method = self.METHOD_LABELS.get(
                event.get("method"),
                event.get("method")
            )
            state = "Réussie" if event.get("success") else "Refusée"
            date = self.format_date(event.get("date", ""))

            lines.append(f"{date}\n{method} : {state}\n")

        self.events_label.text = "\n".join(lines)
        self.status.text = ""


# ÉCRAN 14 : PARAMÈTRES
class SettingsScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        scroll = ScrollView()

        layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(12),
            size_hint_y=None
        )
        layout.bind(minimum_height=layout.setter("height"))

        layout.add_widget(Label(
            text="[b]PARAMÈTRES[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE,
            size_hint_y=None,
            height=dp(45)
        ))

        # --- Apparence : thème clair / sombre ---
        layout.add_widget(self._section_label(
            "Thème d'affichage",
            icon="mobile/assets/icons/theme.png"
        ))

        theme_row = BoxLayout(
            orientation="horizontal",
            spacing=dp(10),
            size_hint_y=None,
            height=dp(45)
        )

        for label, mode in [("CLAIR", "clair"), ("SOMBRE", "sombre")]:
            button = create_button(label, height=45, font_size=13)
            button.bind(
                on_release=lambda instance, m=mode: self.choose_theme(m)
            )
            theme_row.add_widget(button)

        layout.add_widget(theme_row)

        # --- Apparence : couleur d'accent ---
        layout.add_widget(self._section_label(
            "Couleur d'accent",
            icon="mobile/assets/icons/palette.png"
        ))

        accent_row = BoxLayout(
            orientation="horizontal",
            spacing=dp(10),
            size_hint_y=None,
            height=dp(45)
        )

        for label, accent in [
            ("BLEU", "bleu"),
            ("VIOLET", "violet"),
            ("VERT", "vert"),
        ]:
            button = create_button(label, height=45, font_size=13)
            button.bind(
                on_release=lambda instance, a=accent: self.choose_accent(a)
            )
            accent_row.add_widget(button)

        layout.add_widget(accent_row)

        layout.add_widget(Label(
            text="Les choix d'apparence s'appliquent immédiatement.",
            font_size="11sp",
            color=GREY,
            halign="center",
            size_hint_y=None,
            height=dp(30)
        ))

        # --- Langue ---
        layout.add_widget(self._section_label(
            "Langue",
            icon="mobile/assets/icons/langue.png"
        ))

        lang_row = BoxLayout(
            orientation="horizontal",
            spacing=dp(10),
            size_hint_y=None,
            height=dp(45)
        )

        fr_button = create_button("FRANÇAIS", height=45, font_size=13)
        fr_button.bind(on_release=self.choose_language_fr)
        lang_row.add_widget(fr_button)

        # Anglais annoncé honnêtement : pas de fausse fonctionnalité
        en_button = create_button("ANGLAIS (BIENTÔT)", height=45, font_size=12)
        en_button.disabled = True
        lang_row.add_widget(en_button)

        layout.add_widget(lang_row)

        # --- Serveur backend ---
        layout.add_widget(self._section_label(
            "Serveur backend",
            icon="mobile/assets/icons/serveur.png"
        ))

        self.url_input = create_input("http://127.0.0.1:8000")
        layout.add_widget(self.url_input)

        save_button = create_button("ENREGISTRER L'URL", height=48)
        save_button.bind(on_release=self.save_url)
        layout.add_widget(save_button)

        # --- À propos ---
        layout.add_widget(self._section_label(
            "À propos",
            icon="mobile/assets/icons/info.png"
        ))

        about_card = create_card(height=dp(90))
        about_card.add_widget(Label(
            text=(
                "LARACRYPT version 1.0\n"
                "Authenticateur à double authentification (TOTP 30 s)\n"
                "avec étude RSA, ElGamal et sac à dos."
            ),
            font_size="11sp",
            color=TEXT,
            halign="center"
        ))
        layout.add_widget(about_card)

        self.status = create_status()
        layout.add_widget(self.status)

        back = Button(
            text="RETOUR",
            color=GREY,
            background_normal="",
            background_color=(0, 0, 0, 0),
            size_hint=(1, None),
            height=dp(45)
        )
        back.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "dashboard")
        )
        layout.add_widget(back)

        scroll.add_widget(layout)
        self.add_widget(scroll)

    @staticmethod
    def _section_label(text, icon=None):
        row = BoxLayout(
            orientation="horizontal",
            spacing=dp(10),
            size_hint_y=None,
            height=dp(32)
        )

        if icon:
            row.add_widget(Image(
                source=icon,
                size_hint=(None, None),
                size=(dp(26), dp(26))
            ))

        row.add_widget(Label(
            text=f"[b]{text}[/b]",
            markup=True,
            font_size="14sp",
            color=TEXT,
            halign="left"
        ))

        return row

    def on_pre_enter(self, *args):
        app = App.get_running_app()

        self.url_input.text = app.api.base_url
        self.status.text = app.flash_message
        app.flash_message = ""

    def choose_theme(self, mode):
        app = App.get_running_app()

        try:
            app.save_settings({"theme": mode})
        except OSError:
            self.status.text = "Impossible d'enregistrer le thème."
            return

        app.flash_message = f"Thème {mode} appliqué."
        app.apply_appearance(mode=mode)

    def choose_accent(self, accent):
        app = App.get_running_app()

        try:
            app.save_settings({"accent": accent})
        except OSError:
            self.status.text = "Impossible d'enregistrer la couleur."
            return

        app.flash_message = f"Couleur {accent} appliquée."
        app.apply_appearance(accent=accent)

    def choose_language_fr(self, instance):
        app = App.get_running_app()

        try:
            app.save_settings({"language": "fr"})
        except OSError:
            self.status.text = "Impossible d'enregistrer la langue."
            return

        self.status.text = "Langue : français."

    def save_url(self, instance):
        url = self.url_input.text.strip()

        if not (url.startswith("http://") or url.startswith("https://")):
            self.status.text = "URL invalide (http:// ou https:// requis)."
            return

        app = App.get_running_app()

        try:
            app.save_api_url(url)
        except OSError:
            self.status.text = "Impossible d'enregistrer l'URL."
            return

        self.status.text = f"URL enregistrée : {app.api.base_url}"


# ÉCRAN 5 : ESPACE PERSONNEL
class DashboardScreen(Screen):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        self.layout = BoxLayout(
            orientation="vertical",
            padding=dp(25),
            spacing=dp(10)
        )

        self.layout.add_widget(Image(
            source="mobile/assets/logo_laracrypt.jpg",
            size_hint=(1, None),
            height=dp(140),
            fit_mode="contain"
        ))

        self.title_label = Label(
            text="[b]MON ESPACE[/b]",
            markup=True,
            font_size="24sp",
            color=BLUE
        )
        self.layout.add_widget(self.title_label)

        info_card = create_card(height=dp(100))
        self.layout.add_widget(info_card)

        self.user_label = Label(
            text="",
            font_size="16sp",
            color=TEXT
        )
        info_card.add_widget(self.user_label)

        self.totp_label = Label(
            text="",
            font_size="13sp",
            color=GREY
        )
        info_card.add_widget(self.totp_label)

        self.layout.add_widget(BoxLayout())

        menu_row = BoxLayout(
            orientation="horizontal",
            spacing=dp(10),
            size_hint=(1, None),
            height=dp(45)
        )

        history_button = create_button("HISTORIQUE", height=45, font_size=13)
        history_button.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "history")
        )
        menu_row.add_widget(history_button)

        settings_button = create_button("PARAMÈTRES", height=45, font_size=13)
        settings_button.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "settings")
        )
        menu_row.add_widget(settings_button)

        self.layout.add_widget(menu_row)

        crypto_button = create_button("MODULES CRYPTOGRAPHIQUES")
        crypto_button.bind(
            on_release=lambda instance:
            setattr(self.manager, "current", "crypto_hub")
        )
        self.layout.add_widget(crypto_button)

        totp_button = create_button("DOUBLE AUTHENTIFICATION (OTP)")
        totp_button.bind(on_release=self.open_totp_setup)
        self.layout.add_widget(totp_button)

        logout = create_button("SE DÉCONNECTER")
        logout.bind(on_release=self.logout)
        self.layout.add_widget(logout)

        # Emplacement publicitaire réservé : visuel seul, aucune
        # intégration de régie pour l'instant. Placé en bas d'écran,
        # jamais au-dessus des informations sensibles, et aucune
        # donnée utilisateur n'est transmise à un tiers.
        ad_card = create_card(height=dp(45))
        self.layout.add_widget(ad_card)
        ad_card.add_widget(Label(
            text="ESPACE PUBLICITAIRE : emplacement réservé\n(SDK compatible à configurer ultérieurement)",
            font_size="10sp",
            color=GREY,
            halign="center"
        ))

        self.add_widget(self.layout)

    def display_user(self, user):
        self.user_label.text = (
            f"Utilisateur : {user.get('username', '')}\n"
            f"E-mail : {user.get('email', '')}"
        )

        if "totp_enabled" in user:
            state = "activée" if user.get("totp_enabled") else "désactivée"
            self.totp_label.text = f"Double authentification : {state}"

        else:
            self.totp_label.text = ""

    def open_totp_setup(self, instance):
        setup_screen = self.manager.get_screen("totp_setup")
        setup_screen.prepare()
        self.manager.current = "totp_setup"

    def logout(self, instance):
        app = App.get_running_app()
        app.clear_session()
        self.manager.current = "welcome"


# APPLICATION PRINCIPALE
class LARACRYPTApp(App):

    def build(self):

        settings = self.load_settings()

        apply_theme(
            settings.get("theme", "clair"),
            settings.get("accent", "bleu")
        )

        Window.clearcolor = BACKGROUND
        Window.size = (400, 750)
        self.title = "LARACRYPT"

        self.api = ApiService()
        self.executor = ThreadPoolExecutor(max_workers=2)

        # URL du backend éventuellement personnalisée (paramètres)
        saved_url = settings.get("api_url")

        if saved_url:
            self.api.base_url = saved_url.rstrip("/")

        manager = ScreenManager(
            transition=NoTransition()
        )

        self._add_screens(manager)

        self.manager = manager
        self.current_user = None
        self.flash_message = ""

        # Vérification d'une session précédente
        token = self.load_session()

        if token:
            manager.current = "welcome"

            self.run_async(
                lambda: self.api.get_profile(token),
                lambda future: self.on_session_check_result(future)
            )

        return manager

    def _add_screens(self, manager):
        """Crée tous les écrans (utilisé au build et au rechargement)."""

        manager.add_widget(HomeScreen(name="home"))
        manager.add_widget(WelcomeScreen(name="welcome"))
        manager.add_widget(RegisterScreen(name="register"))
        manager.add_widget(LoginScreen(name="login"))
        manager.add_widget(OtpLoginScreen(name="otp_login"))
        manager.add_widget(TotpSetupScreen(name="totp_setup"))
        manager.add_widget(DashboardScreen(name="dashboard"))
        manager.add_widget(CryptoHubScreen(name="crypto_hub"))
        manager.add_widget(RsaScreen(name="rsa"))
        manager.add_widget(ElGamalScreen(name="elgamal"))
        manager.add_widget(KnapsackScreen(name="knapsack"))
        manager.add_widget(ComparisonScreen(name="comparison"))
        manager.add_widget(HistoryScreen(name="history"))
        manager.add_widget(SettingsScreen(name="settings"))

    def rebuild_interface(self):
        """Recrée tous les écrans avec la palette courante.

        Nécessaire car les couleurs Kivy sont fixées à la création
        des widgets. L'écran courant est conservé.
        """

        current = self.manager.current

        # Annule les compteurs à rebours des anciens écrans
        for screen in self.manager.screens:
            try:
                screen.on_leave()
            except Exception:
                pass

        self.manager.clear_widgets()
        self._add_screens(self.manager)

        if current in self.manager.screen_names:
            self.manager.current = current
        else:
            self.manager.current = "home"

    def apply_appearance(self, mode=None, accent=None):
        """Applique immédiatement thème et couleur d'accent."""

        settings = self.load_settings()

        mode = mode or settings.get("theme", "clair")
        accent = accent or settings.get("accent", "bleu")

        apply_theme(mode, accent)
        Window.clearcolor = BACKGROUND
        self.rebuild_interface()

    def run_async(self, function, callback):

        future = self.executor.submit(function)

        def completed(future):
            Clock.schedule_once(
                lambda dt: callback(future),
                0
            )

        future.add_done_callback(completed)

    def save_session(self, token, user):

        session_dir = Path(self.user_data_dir)
        session_dir.mkdir(parents=True, exist_ok=True)

        session_file = session_dir / "session.json"

        session_file.write_text(
            json.dumps({
                "access_token": token,
                "user": user
            }),
            encoding="utf-8"
        )

        try:
            os.chmod(session_file, 0o600)
        except OSError:
            pass

    def load_session(self):

        session_file = Path(self.user_data_dir) / "session.json"

        if not session_file.exists():
            return None

        try:
            session_data = json.loads(
                session_file.read_text(encoding="utf-8")
            )

            token = session_data.get("access_token")

            if not isinstance(token, str) or not token.strip():
                self.clear_session()
                return None

            return token

        except (json.JSONDecodeError, OSError, AttributeError):
            self.clear_session()
            return None

    def restore_session(self, success, result):

        if success:
            user = result.get("user", {})

            if not user.get("id"):
                self.clear_session()
                self.manager.current = "welcome"
                return

            self.show_dashboard(user)

        else:
            error_message = str(result).lower()

            if ("session expirée" in error_message or "jeton invalide" in error_message or "désactivé" in error_message):
                self.clear_session()
                self.manager.current = "welcome"

            else:
                self.manager.current = "welcome"
                login_screen = self.manager.get_screen("login")
                login_screen.status.text = (
                    "Impossible de vérifier votre session. \n"
                    "Vérifiez votre connexion et réessayez."
                )


    def on_session_check_result(self, future):

        try:
            success, result = future.result()
        except Exception:
            self.manager.current = "welcome"
            return

        self.restore_session(success, result)


    def clear_session(self):

        session_file = Path(self.user_data_dir) / "session.json"

        if session_file.exists():
            session_file.unlink()

    def show_dashboard(self, user):

        self.current_user = user

        dashboard = self.manager.get_screen("dashboard")
        dashboard.display_user(user)

        self.manager.current = "dashboard"

    def _totp_secrets_file(self):
        return Path(self.user_data_dir) / "totp_secrets.json"

    def _read_totp_secrets(self):

        secrets_file = self._totp_secrets_file()

        if not secrets_file.exists():
            return {}

        try:
            data = json.loads(
                secrets_file.read_text(encoding="utf-8")
            )

            return data if isinstance(data, dict) else {}

        except (json.JSONDecodeError, OSError):
            return {}

    def save_totp_secret(self, username, secret):
        """Mémorise localement le secret TOTP (rôle authentificateur).

        Limitation documentée : le secret est stocké en clair sur
        l'appareil, comme dans les authentificateurs grand public.
        """

        secrets_data = self._read_totp_secrets()
        secrets_data[username] = secret

        secrets_file = self._totp_secrets_file()
        secrets_file.parent.mkdir(parents=True, exist_ok=True)
        secrets_file.write_text(
            json.dumps(secrets_data),
            encoding="utf-8"
        )

        try:
            os.chmod(secrets_file, 0o600)
        except OSError:
            pass

    def load_totp_secret(self, username):
        return self._read_totp_secrets().get(username)

    def _rsa_private_file(self):
        return Path(self.user_data_dir) / "rsa_private.json"

    def save_rsa_private(self, username, keypair):
        """Mémorise la clé privée RSA localement.

        Limitation documentée : stockage sur l'appareil, comme le
        secret TOTP. La clé privée ne quitte jamais l'appareil.
        """

        private_file = self._rsa_private_file()

        data = {}

        if private_file.exists():
            try:
                data = json.loads(private_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                data = {}

        if not isinstance(data, dict):
            data = {}

        data[username] = {
            "n": keypair["n"],
            "e": keypair["e"],
            "d": keypair["d"],
            "p": keypair["p"],
            "q": keypair["q"],
        }

        private_file.parent.mkdir(parents=True, exist_ok=True)
        private_file.write_text(json.dumps(data), encoding="utf-8")

        try:
            os.chmod(private_file, 0o600)
        except OSError:
            pass

    def _settings_file(self):
        return Path(self.user_data_dir) / "settings.json"

    def load_settings(self):
        settings_file = self._settings_file()

        if not settings_file.exists():
            return {}

        try:
            data = json.loads(
                settings_file.read_text(encoding="utf-8")
            )

            return data if isinstance(data, dict) else {}

        except (json.JSONDecodeError, OSError):
            return {}

    def save_settings(self, patch):
        """Fusionne des paramètres dans settings.json."""

        settings = self.load_settings()
        settings.update(patch)

        settings_file = self._settings_file()
        settings_file.parent.mkdir(parents=True, exist_ok=True)
        settings_file.write_text(
            json.dumps(settings),
            encoding="utf-8"
        )

        return settings

    def save_api_url(self, url):
        """Enregistre l'URL du backend et l'applique immédiatement."""

        self.save_settings({"api_url": url})
        self.api.base_url = url.rstrip("/")

    def load_rsa_private(self, username):
        private_file = self._rsa_private_file()

        if not private_file.exists():
            return None

        try:
            data = json.loads(private_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

        keypair = data.get(username) if isinstance(data, dict) else None

        if not isinstance(keypair, dict) or "n" not in keypair:
            return None

        return keypair

    def _elgamal_demo_file(self):
        return Path(self.user_data_dir) / "elgamal_demo.json"

    def save_elgamal_demo_keypair(self, keypair):
        """Mémoïse la paire ElGamal de démonstration (génération coûteuse)."""

        demo_file = self._elgamal_demo_file()

        demo_file.parent.mkdir(parents=True, exist_ok=True)
        demo_file.write_text(
            json.dumps({
                "p": keypair["p"],
                "q": keypair["q"],
                "g": keypair["g"],
                "x": keypair["x"],
                "y": keypair["y"],
            }),
            encoding="utf-8"
        )

        try:
            os.chmod(demo_file, 0o600)
        except OSError:
            pass

    def load_elgamal_demo_keypair(self):

        demo_file = self._elgamal_demo_file()

        if not demo_file.exists():
            return None

        try:
            data = json.loads(demo_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

        if not isinstance(data, dict) or "p" not in data:
            return None

        return data

    def on_stop(self):
        self.executor.shutdown(wait=False, cancel_futures=True)


if __name__ == "__main__":
    LARACRYPTApp().run()