<p align="center">
  <img src="docs/assets/wirepulse-hero.jpg" alt="WirePulse — Cliente nativo Linux Kernel WireGuard + Kill-Switch nftables" width="100%" />
</p>

# WirePulse

Cliente **WireGuard** nativo en **C11 (~108 KB)** para Linux. Configura el módulo `wireguard` directo en el kernel mediante sockets **Netlink** (sin depender de `wg`, `wg-quick`, Docker ni Electron), aplica un **Kill-Switch estricto en `nftables`** e importa perfiles `.conf` estándar.

🌐 **Página del proyecto:** [mylnzon58.github.io/wirepulse](https://mylnzon58.github.io/wirepulse/)

---

## Qué hace

- **WireGuard directo en kernel (`NETLINK_GENERIC` / `NETLINK_ROUTE`):** crea `wgpulse0`, aplica claves X25519/PSK y lee tráfico RX/TX + handshake directo del kernel.
- **Kill-Switch atómico (`nftables`):** tabla `inet wirepulse_killswitch` con `policy drop` saliente; deja pasar solo loopback, el túnel, paquetes marcados (`fwmark 0xca6c`), LAN local y DHCP. Se desmonta solo al desconectar o cerrar la ventana.
- **Perfiles `.conf` estándar:** importa configuraciones de **Mullvad**, **IVPN**, **Proton VPN** o tu propio **VPS** (`PrivateKey`, `Address`, `DNS`, `MTU`, `PublicKey`, `PresharedKey`, `Endpoint`, `PersistentKeepalive`).
- **Modo rápido opcional (compatible con WARP):** rotación de endpoint UDP y claves X25519 en caliente vía Netlink, manual o con temporizador.
- **UI nativa GTK3:** tema **Claro** por defecto + botón a **OLED Puro (`#000000`)**. Pide contraseña una sola vez vía `pkexec` al conectar.
- **Cero secretos en el código:** tus perfiles y claves se guardan solo en `~/.config/wirepulse/` con permisos `0600`.

---

## Compatibilidad

| Entorno | Estado | Requisitos |
| --- | --- | --- |
| **Linux escritorio (`x86_64` / `ARM64`)** | Soportado | Kernel ≥ 5.6 con módulo `wireguard`, `nftables`, `iproute2`, `systemd-resolved`, `libssl3`, `libgtk-3`, `pkexec`. Probado en Ubuntu 24.04 LTS (Wayland/X11); compatible con Debian 12+, Fedora, Arch, Mint y Pop!_OS. |
| **Raspberry Pi / SBC / Linux headless** | Soportado por CLI | Mismos requisitos de kernel/red. Usa `--connect`, `--connect-profile`, `--rotate`, `--disconnect`, `--status`. |
| **Windows / macOS** | No soportado | Depende de Netlink y `nftables` exclusivos del kernel de Linux. |

---

## Instalación rápida

Dependencias de compilación en Ubuntu / Debian:

```bash
sudo apt update && sudo apt install -y gcc make libssl-dev nftables iproute2 libgtk-3-0 policykit-1
```

Compilar e instalar en `~/.local/bin/wirepulse` y en el menú de aplicaciones:

```bash
git clone https://github.com/mylnzon58/wirepulse.git
cd wirepulse
chmod +x install.sh && ./install.sh
```

Para correr pruebas unitarias y verificación completa:

```bash
./scripts/verify-all.sh
```

### Uso desde terminal (opcional)

```bash
wirepulse                             # Abre la app gráfica
wirepulse --import ~/mullvad-se.conf  # Importa un perfil WireGuard
sudo wirepulse --connect-profile mullvad-se
sudo wirepulse --connect              # Modo rápido con Kill-Switch
sudo wirepulse --rotate               # Rota endpoint en caliente
sudo wirepulse --disconnect           # Restaura rutas, DNS y firewall
wirepulse --status                    # IP pública, túnel y estado del Kill-Switch
```

---

## Cómo adaptarlo a tu gusto

El proyecto separa responsabilidades en 4 carpetas dentro de `src/` para que puedas modificar una parte sin romper el resto:

| Capa | Archivo | Qué puedes personalizar |
| --- | --- | --- |
| **Dominio** | `src/domain/wg_profile.c` | Parser de `.conf`, validaciones estrictas, rangos de MTU/puerto. |
| **Kernel y Firewall** | `src/infrastructure/wg_netlink.c` | Nombre de interfaz (`wgpulse0`), `fwmark`, reglas `nftables` (ej. abrir puertos LAN extra) y DNS. |
| **Red y Proveedores** | `src/infrastructure/warp_api.c` | Pool de endpoints/puertos, integración con tu propia API de VPN o servicio de chequeo de IP. |
| **Worker y Controlador** | `src/application/worker.c` · `controller.c` | Protocolo IPC con doble validación, separación de privilegios y automatizaciones. |
| **Interfaz** | `src/interface/gui.c` | Paleta Claro/OLED, botones y flujos GTK3 (o reemplázala por CLI puro / Qt). |

Si quieres compilar **solo para servidor sin GTK3**, basta quitar `src/interface/gui.c` y las flags `-l:libgtk-3...` del `Makefile` y dejar `main.c` en modo CLI.

---

## Aviso legal

Licencia **MIT** — consulta [LICENSE](LICENSE).  
**WirePulse** es un proyecto independiente de código abierto y **no está afiliado ni respaldado por Cloudflare Inc. ni por WireGuard LLC**. El modo rápido opcional utiliza endpoints comunitarios compatibles; cada usuario es responsable de cumplir los Términos de Servicio de su proveedor VPN y las leyes locales.

---

## Apoyar el proyecto

Si WirePulse te ahorró tiempo o te sirvió como base para tu propio cliente en C, puedes apoyar su mantenimiento:

- ⭐ Dejando una estrella en [github.com/mylnzon58/wirepulse](https://github.com/mylnzon58/wirepulse)
- 💖 **GitHub Sponsors:** [github.com/sponsors/mylnzon58](https://github.com/sponsors/mylnzon58)
- 🍵 **Tecito (Argentina / LATAM):** [tecito.app/juanjoclassic](https://tecito.app/juanjoclassic)
- 🚀 **Patreon:** [patreon.com/JuanjoClassic](https://www.patreon.com/JuanjoClassic)
