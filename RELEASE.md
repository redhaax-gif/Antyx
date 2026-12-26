# Antyx V0.1

Première version expérimentale pour Linux et Windows x86-64.

- **Linux** · Lancez une application dans une session temporaire. Le réseau est coupé par défaut. Le profil strict accepte une liste de secours SOCKS5 et ferme la session si aucun relais ne répond.
- **Audit local** · Examinez 18 contrôles en mode approfondi, comparez deux rapports ou exportez les résultats.
- **Windows** · Lancez un exécutable dans une boîte Sandboxie existante. Le filtrage et les audits Linux ne sont pas inclus sous Windows.

## Démarrage

Vérifiez votre archive avec `SHA256SUMS` puis extrayez-la.

- Linux · Compilation Ubuntu 24.04. Installez Qt 6 Widgets, Python 3, Bubblewrap, Xephyr et les utilitaires X11. Lancez `./antyx` depuis une session X11.
- Windows · Installez Sandboxie-Plus et le runtime Microsoft Visual C++ x64. Exécutez `antyx.exe` en conservant les DLL et dossiers à côté.

Une bascule change potentiellement votre IP de sortie. Les connexions coupées doivent être rouvertes par l’application. Un relais SOCKS5 peut observer votre IP et les destinations demandées. Le score de l’audit ne garantit pas l’anonymat. Utilisez des programmes de confiance.

[Guide et format des listes](https://github.com/redhaax-gif/Antyx/blob/V0.1/docs/GUIDE.md) · [Limites](https://github.com/redhaax-gif/Antyx/blob/V0.1/SECURITY.md)
