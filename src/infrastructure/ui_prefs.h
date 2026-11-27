#ifndef UI_PREFS_H
#define UI_PREFS_H

/* Persisted UI preferences (~/.config/fastwarp-vpn/ui.conf, mode 0600) */
int  ui_prefs_load_dark_mode(void);
void ui_prefs_save_dark_mode(int dark);

#endif /* UI_PREFS_H */

