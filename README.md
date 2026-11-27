<p align="center">
  <img src="docs/assets/wirepulse-hero.jpg" alt="WirePulse — Cliente nativo WireGuard para Linux y Windows con Kill-Switch en kernel" width="100%" />
</p>

# WirePulse

Cliente **WireGuard** nativo en **C11 puro** para **Linux y Windows 10/11** (sin Electron, sin Docker, sin DLLs faltantes). Habla directo con el driver WireGuard del kernel, bloquea fugas a nivel de firewall de sistema e importa perfiles `.conf` estándar.

🌐 **Página del proyecto:** [mylnzon58.github.io/wirepulse](https://mylnzon58.github.io/wirepulse/)  
📦 **Descargas listas (Windows `.zip` + Linux `.tar.gz`):** [GitHub Releases](https://github.com/mylnzon58/wirepulse/releases/latest)

---

## Qué hace

- **WireGuard nativo en el kernel:**
  - **Linux:** módulo `wireguard` vía **Netlink** (`NETLINK_GENERIC` / `NETLINK_ROUTE`), interfaz `wgpulse0`, sin depender de `wg` ni `wg-quick` (~108 KB).
  - **Windows 10/11 (x64):** driver oficial WHQL **`wireguard-nt` (`wireguard.dll`)**, compilado estático (`/MT`) con **WinHTTP TLS 1.3** y **X25519 RFC 7748** embebido (cero OpenSSL, cero VC++ Redistributable).
- **Kill-Switch real en kernel (0 fugas):**
  - **Linux:** tabla `inet wirepulse_killswitch` en **`nftables`** (`policy drop` saliente).
  - **Windows:** sesión dinámica **WFP (*Windows Filtering Platform*)** (`FWPM_SESSION_FLAG_DYNAMIC`) que se libera sola incluso si se cierra el proceso a la fuerza.
- **Perfiles `.conf` estándar:** importa configuraciones de **Mullvad**, **IVPN**, **Proton VPN** o tu propio **VPS** (`PrivateKey`, `Address`, `DNS`, `MTU`, `PublicKey`, `PresharedKey`, `Endpoint`, `PersistentKeepalive`).
- **Modo rápido opcional (compatible con WARP):** rotación de endpoint UDP y claves X25519 en caliente, manual o con temporizador.
- **UI nativa Claro + OLED Puro (`#000000`):** GTK3 en Linux y Win32 nativo en Windows con barra oscura DWM.
- **Cero secretos en el código:** perfiles y claves se guardan localmente (`~/.config/wirepulse/` en `0600` en Linux, `%APPDATA%\WirePulse\` en Windows).

---

## Compatibilidad

| Plataforma | Estado | Cómo funciona |
| --- | --- | --- |
| **Windows 10 / 11 (`x64`)** | Soportado (GUI + CLI) | Descarga `wirepulse-windows-x64.zip` desde [Releases](https://github.com/mylnzon58/wirepulse/releases/latest), extrae `wirepulse.exe` junto a `wireguard.dll` y haz doble clic. Sin instalar DLLs ni runtimes. |
| **Linux escritorio (`x86_64` / `ARM64`)** | Soportado (GUI + CLI) | Kernel ≥ 5.6 con módulo `wireguard`, `nftables`, `iproute2`, `systemd-resolved`, `libssl3`, `libgtk-3`, `pkexec`. Probado en Ubuntu 24.04; compatible con Debian 12+, Fedora, Arch, Mint y Pop!_OS. |
| **Raspberry Pi / Servidores Linux** | Soportado por CLI | Usa `--import`, `--connect-profile`, `--connect`, `--rotate`, `--disconnect`, `--status`. |
| **macOS** | No soportado aún | Requiere adaptador `utun` + `pfctl` (pendiente). |

---

## Instalación rápida

### Windows 10 / 11 (sin compilar)
1. Descarga **`wirepulse-windows-x64.zip`** desde [Releases](https://github.com/mylnzon58/wirepulse/releases/latest).
2. Extrae todo en una carpeta (mantén `wirepulse.exe` y `wireguard.dll` juntos).
3. Doble clic en `wirepulse.exe` (acepta UAC para crear el adaptador WireGuard NT y activar WFP).

> *Para compilar desde código en Windows con MSVC (x64 Native Tools Command Prompt): ejecuta `build-windows.bat`.*

### Linux (Ubuntu / Debian)
```bash
sudo apt update && sudo apt install -y gcc make libssl-dev nftables iproute2 libgtk-3-0 policykit-1
git clone https://github.com/mylnzon58/wirepulse.git
cd wirepulse && chmod +x install.sh && ./install.sh
```

Verificación y tests unitarios:
```bash
./scripts/verify-all.sh
```

### Uso por consola (Linux y Windows)
```bash
wirepulse --import ~/mullvad-se.conf
sudo wirepulse --connect-profile mullvad-se   # Linux
sudo wirepulse --connect                      # Linux modo rápido + Kill-Switch
sudo wirepulse --rotate                       # Rota endpoint en caliente
sudo wirepulse --disconnect                   # Restaura red, DNS y firewall
wirepulse --status                            # IP pública y estado
```

---

## Cómo adaptarlo a tu gusto

El dominio es compartido entre Linux y Windows; cada sistema tiene su adaptador aislado:

| Capa | Archivo | Qué puedes personalizar |
| --- | --- | --- |
| **Dominio compartido** | `src/domain/wg_profile.c` | Parser `.conf`, validaciones estrictas, rangos MTU/puerto. |
| **Linux Kernel y Firewall** | `src/infrastructure/wg_netlink.c` | Interfaz (`wgpulse0`), `fwmark`, reglas `nftables` y DNS. |
| **Linux Red / GUI** | `src/infrastructure/warp_api.c` · `src/interface/gui.c` | Endpoints, proveedor propio o interfaz GTK3 (o quitar GTK3 para CLI puro). |
| **Windows Kernel y WFP** | `src/platform/win32/wg_win32.c` · `wfp_killswitch.c` | Adaptador WireGuard NT, rutas `iphlpapi` y filtros WFP. |
| **Windows TLS / Crypto / GUI** | `src/platform/win32/warp_win32.c` · `curve25519.c` · `gui_win32.c` | WinHTTP TLS 1.3, X25519 RFC 7748 y ventana Win32 Claro/OLED. |

---

## Aviso legal

Licencia **MIT** — consulta [LICENSE](LICENSE).  
**WirePulse** es un proyecto independiente de código abierto y **no está afiliado ni respaldado por Cloudflare Inc. ni por WireGuard LLC**. El binario de Windows empaqueta `wireguard.dll` oficial sin modificar de [wireguard-nt](https://www.wireguard.com/wireguard-nt/) (licencia MIT/GPL-2.0, verificado por SHA-256 en CI). Cada usuario es responsable de cumplir los Términos de Servicio de su proveedor VPN.

---

## Apoyar el proyecto

Si WirePulse te sirvió en Linux o Windows, puedes apoyar su mantenimiento:

- ⭐ Dejando una estrella en [github.com/mylnzon58/wirepulse](https://github.com/mylnzon58/wirepulse)
- 💖 **GitHub Sponsors:** [github.com/sponsors/mylnzon58](https://github.com/sponsors/mylnzon58)
- 🍵 **Tecito (Argentina / LATAM):** [tecito.app/juanjoclassic](https://tecito.app/juanjoclassic)
- 🚀 **Patreon:** [patreon.com/JuanjoClassic](https://www.patreon.com/JuanjoClassic)
