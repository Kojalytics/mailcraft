//! Kojalytics license check. The app opens its documents only on a computer where the Kojalytics
//! Launcher has activated a license key (Settings › License): the launcher saves a certificate,
//! signed by Kojalytics, for this machine; the app checks the signature and the machine offline.
//! Until then it shows a lock screen instead, and checks again every few seconds. The lock screen
//! speaks the computer's language (the launcher's languages; English otherwise).
//!
//! Shared verbatim by every Koja app (`apps/<app>/src/license.rs` or `crates/ui-egui/src/license.rs`).

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Kojalytics' certificate-signing public key (Ed25519, raw); the launcher's `license::PUBLIC_KEY`.
const PUBLIC_KEY: [u8; 32] = [
    0x7a, 0x55, 0x81, 0x5a, 0xb1, 0xae, 0xda, 0xdc, 0xd7, 0x34, 0x0d, 0xcd, 0x52, 0xf4, 0x3a, 0x6c, 0xf9, 0x8d, 0x74, 0xcb, 0x7f, 0x7f,
    0x64, 0xab, 0x0b, 0x1b, 0x16, 0x22, 0x00, 0xc2, 0xdc, 0x14,
];
/// The shop: German page for German, the English page for every other language.
const SHOP_URL_DE: &str = "https://www.kojalytics.com/software#preise";
const SHOP_URL_EN: &str = "https://www.kojalytics.com/en#preise";
const LAUNCHER_BUNDLE_ID: &str = "com.kojalytics.artcraft-launcher";
const RECHECK: Duration = Duration::from_secs(3);

/// Everything the lock screen can say. The menu names match the launcher's own translations.
#[derive(Clone, Copy)]
enum Msg {
    Title,
    TrialEndedTitle,
    HowToStart,
    HowToBuy,
    OpenLauncher,
    BuyLicense,
    NoDevice,
    NoLauncherFolder,
    NotActivated,
    InvalidLicense,
    OtherComputer,
    InvalidTrial,
    TrialOtherComputer,
    WrongClock,
    TrialEnded,
}

const LANGS: [(&str, [&str; 15]); 11] = [
    ("en", [
        "License required",
        "Trial ended",
        "In the Kojalytics Launcher, go to Settings › License to start the free 3-day trial\nor to activate your license key. This app unlocks itself afterwards.",
        "Buy a license on kojalytics.com and activate it in the Kojalytics Launcher under Settings › License.\nThis app unlocks itself afterwards.",
        "Open Kojalytics Launcher",
        "Buy a license · kojalytics.com",
        "This computer's device ID can't be read.",
        "The Kojalytics Launcher's folder wasn't found.",
        "No license is activated on this computer yet.",
        "The saved license is invalid. Please activate it again in the Kojalytics Launcher.",
        "The license was activated on another computer.",
        "The saved trial is invalid. Please start it again in the Kojalytics Launcher.",
        "The trial was started on another computer.",
        "This computer's date and time are wrong. Please set them correctly.",
        "Your free 3-day trial has ended.",
    ]),
    ("de", [
        "Lizenz erforderlich",
        "Test abgelaufen",
        "Starte im Kojalytics Launcher unter Einstellungen › Lizenz den kostenlosen 3-Tage-Test\noder aktiviere deinen Lizenzschlüssel. Diese App entsperrt sich danach automatisch.",
        "Kaufe eine Lizenz auf kojalytics.com und aktiviere sie im Kojalytics Launcher unter Einstellungen › Lizenz.\nDiese App entsperrt sich danach automatisch.",
        "Kojalytics Launcher öffnen",
        "Lizenz kaufen · kojalytics.com",
        "Die Geräte-ID dieses Computers ist nicht lesbar.",
        "Der Ordner des Kojalytics Launchers wurde nicht gefunden.",
        "Auf diesem Computer ist noch keine Lizenz aktiviert.",
        "Die gespeicherte Lizenz ist ungültig. Bitte aktiviere sie im Kojalytics Launcher neu.",
        "Die Lizenz wurde auf einem anderen Computer aktiviert.",
        "Der gespeicherte Test ist ungültig. Bitte starte ihn im Kojalytics Launcher neu.",
        "Der Test wurde auf einem anderen Computer gestartet.",
        "Datum und Uhrzeit dieses Computers stimmen nicht. Bitte stelle sie richtig ein.",
        "Dein kostenloser 3-Tage-Test ist abgelaufen.",
    ]),
    ("fr", [
        "Licence requise",
        "Essai terminé",
        "Dans le Kojalytics Launcher, ouvrez Réglages › Licence pour démarrer l'essai gratuit de 3 jours\nou activer votre clé de licence. Cette app se déverrouille ensuite automatiquement.",
        "Achetez une licence sur kojalytics.com et activez-la dans le Kojalytics Launcher sous Réglages › Licence.\nCette app se déverrouille ensuite automatiquement.",
        "Ouvrir le Kojalytics Launcher",
        "Acheter une licence · kojalytics.com",
        "L'identifiant de cet ordinateur est illisible.",
        "Le dossier du Kojalytics Launcher est introuvable.",
        "Aucune licence n'est encore activée sur cet ordinateur.",
        "La licence enregistrée n'est pas valide. Activez-la à nouveau dans le Kojalytics Launcher.",
        "La licence a été activée sur un autre ordinateur.",
        "L'essai enregistré n'est pas valide. Démarrez-le à nouveau dans le Kojalytics Launcher.",
        "L'essai a été démarré sur un autre ordinateur.",
        "La date et l'heure de cet ordinateur sont incorrectes. Veuillez les corriger.",
        "Votre essai gratuit de 3 jours est terminé.",
    ]),
    ("es", [
        "Se necesita una licencia",
        "Prueba terminada",
        "En el Kojalytics Launcher, ve a Ajustes › Licencia para empezar la prueba gratuita de 3 días\no activar tu clave de licencia. Después, esta app se desbloquea sola.",
        "Compra una licencia en kojalytics.com y actívala en el Kojalytics Launcher, en Ajustes › Licencia.\nDespués, esta app se desbloquea sola.",
        "Abrir Kojalytics Launcher",
        "Comprar licencia · kojalytics.com",
        "No se puede leer el ID de este equipo.",
        "No se encontró la carpeta del Kojalytics Launcher.",
        "Todavía no hay ninguna licencia activada en este equipo.",
        "La licencia guardada no es válida. Vuelve a activarla en el Kojalytics Launcher.",
        "La licencia se activó en otro equipo.",
        "La prueba guardada no es válida. Vuelve a iniciarla en el Kojalytics Launcher.",
        "La prueba se inició en otro equipo.",
        "La fecha y la hora de este equipo no son correctas. Corrígelas, por favor.",
        "Tu prueba gratuita de 3 días ha terminado.",
    ]),
    ("pt", [
        "Licença necessária",
        "Teste encerrado",
        "No Kojalytics Launcher, abra Configurações › Licença para iniciar o teste grátis de 3 dias\nou ativar sua chave de licença. Depois, este app se desbloqueia sozinho.",
        "Compre uma licença em kojalytics.com e ative-a no Kojalytics Launcher em Configurações › Licença.\nDepois, este app se desbloqueia sozinho.",
        "Abrir o Kojalytics Launcher",
        "Comprar licença · kojalytics.com",
        "Não é possível ler o ID deste computador.",
        "A pasta do Kojalytics Launcher não foi encontrada.",
        "Ainda não há nenhuma licença ativada neste computador.",
        "A licença salva é inválida. Ative-a novamente no Kojalytics Launcher.",
        "A licença foi ativada em outro computador.",
        "O teste salvo é inválido. Inicie-o novamente no Kojalytics Launcher.",
        "O teste foi iniciado em outro computador.",
        "A data e a hora deste computador estão erradas. Corrija-as, por favor.",
        "Seu teste grátis de 3 dias terminou.",
    ]),
    ("pl", [
        "Wymagana licencja",
        "Okres próbny zakończony",
        "W Kojalytics Launcher otwórz Ustawienia › Licencja, aby rozpocząć bezpłatny 3-dniowy okres próbny\nlub aktywować klucz licencyjny. Potem ta aplikacja odblokuje się sama.",
        "Kup licencję na kojalytics.com i aktywuj ją w Kojalytics Launcher w Ustawienia › Licencja.\nPotem ta aplikacja odblokuje się sama.",
        "Otwórz Kojalytics Launcher",
        "Kup licencję · kojalytics.com",
        "Nie można odczytać identyfikatora tego komputera.",
        "Nie znaleziono folderu Kojalytics Launcher.",
        "Na tym komputerze nie aktywowano jeszcze licencji.",
        "Zapisana licencja jest nieprawidłowa. Aktywuj ją ponownie w Kojalytics Launcher.",
        "Licencję aktywowano na innym komputerze.",
        "Zapisany okres próbny jest nieprawidłowy. Rozpocznij go ponownie w Kojalytics Launcher.",
        "Okres próbny rozpoczęto na innym komputerze.",
        "Data i godzina na tym komputerze są nieprawidłowe. Ustaw je poprawnie.",
        "Twój bezpłatny 3-dniowy okres próbny się zakończył.",
    ]),
    ("cs", [
        "Vyžadována licence",
        "Zkušební verze skončila",
        "V Kojalytics Launcheru otevřete Nastavení › Licence a spusťte bezplatnou 3denní zkušební verzi\nnebo aktivujte licenční klíč. Tato aplikace se pak sama odemkne.",
        "Kupte si licenci na kojalytics.com a aktivujte ji v Kojalytics Launcheru v Nastavení › Licence.\nTato aplikace se pak sama odemkne.",
        "Otevřít Kojalytics Launcher",
        "Koupit licenci · kojalytics.com",
        "ID tohoto počítače nelze přečíst.",
        "Složka Kojalytics Launcheru nebyla nalezena.",
        "Na tomto počítači zatím není aktivována žádná licence.",
        "Uložená licence je neplatná. Aktivujte ji znovu v Kojalytics Launcheru.",
        "Licence byla aktivována na jiném počítači.",
        "Uložená zkušební verze je neplatná. Spusťte ji znovu v Kojalytics Launcheru.",
        "Zkušební verze byla spuštěna na jiném počítači.",
        "Datum a čas tohoto počítače nejsou správné. Nastavte je prosím správně.",
        "Vaše bezplatná 3denní zkušební verze skončila.",
    ]),
    ("hu", [
        "Licenc szükséges",
        "A próbaidő lejárt",
        "A Kojalytics Launcherben nyisd meg a Beállítások › Licenc részt, és indítsd el az ingyenes 3 napos próbát,\nvagy aktiváld a licenckulcsodat. Ez az alkalmazás ezután magától feloldódik.",
        "Vásárolj licencet a kojalytics.com oldalon, és aktiváld a Kojalytics Launcherben a Beállítások › Licenc részen.\nEz az alkalmazás ezután magától feloldódik.",
        "Kojalytics Launcher megnyitása",
        "Licenc vásárlása · kojalytics.com",
        "A számítógép azonosítója nem olvasható.",
        "A Kojalytics Launcher mappája nem található.",
        "Ezen a számítógépen még nincs aktivált licenc.",
        "A mentett licenc érvénytelen. Aktiváld újra a Kojalytics Launcherben.",
        "A licencet egy másik számítógépen aktiválták.",
        "A mentett próba érvénytelen. Indítsd el újra a Kojalytics Launcherben.",
        "A próbát egy másik számítógépen indították el.",
        "A számítógép dátuma és ideje nem stimmel. Kérjük, állítsd be helyesen.",
        "Az ingyenes 3 napos próbaidőd lejárt.",
    ]),
    ("ru", [
        "Требуется лицензия",
        "Пробный период закончился",
        "В Kojalytics Launcher откройте Настройки › Лицензия, чтобы начать бесплатный 3-дневный пробный период\nили активировать лицензионный ключ. После этого приложение разблокируется само.",
        "Купите лицензию на kojalytics.com и активируйте её в Kojalytics Launcher в разделе Настройки › Лицензия.\nПосле этого приложение разблокируется само.",
        "Открыть Kojalytics Launcher",
        "Купить лицензию · kojalytics.com",
        "Не удаётся прочитать идентификатор этого компьютера.",
        "Папка Kojalytics Launcher не найдена.",
        "На этом компьютере ещё не активирована лицензия.",
        "Сохранённая лицензия недействительна. Активируйте её заново в Kojalytics Launcher.",
        "Лицензия была активирована на другом компьютере.",
        "Сохранённый пробный период недействителен. Начните его заново в Kojalytics Launcher.",
        "Пробный период был начат на другом компьютере.",
        "Дата и время на этом компьютере неверны. Пожалуйста, исправьте их.",
        "Ваш бесплатный 3-дневный пробный период закончился.",
    ]),
    ("ja", [
        "ライセンスが必要です",
        "試用期間が終了しました",
        "Kojalytics Launcher の 設定 › ライセンス で 3 日間の無料試用を開始するか、\nライセンスキーを有効にしてください。その後、このアプリは自動的にロック解除されます。",
        "kojalytics.com でライセンスを購入し、Kojalytics Launcher の 設定 › ライセンス で有効にしてください。\nその後、このアプリは自動的にロック解除されます。",
        "Kojalytics Launcher を開く",
        "ライセンスを購入 · kojalytics.com",
        "このコンピューターのデバイス ID を読み取れません。",
        "Kojalytics Launcher のフォルダーが見つかりません。",
        "このコンピューターではまだライセンスが有効になっていません。",
        "保存されたライセンスが無効です。Kojalytics Launcher でもう一度有効にしてください。",
        "このライセンスは別のコンピューターで有効にされています。",
        "保存された試用版が無効です。Kojalytics Launcher でもう一度開始してください。",
        "この試用版は別のコンピューターで開始されています。",
        "このコンピューターの日付と時刻が正しくありません。正しく設定してください。",
        "3 日間の無料試用期間が終了しました。",
    ]),
    ("zh", [
        "需要许可证",
        "试用已结束",
        "请在 Kojalytics Launcher 的 设置 › 许可证 中开始 3 天免费试用，\n或激活你的许可证密钥。之后此应用会自动解锁。",
        "请在 kojalytics.com 购买许可证，并在 Kojalytics Launcher 的 设置 › 许可证 中激活。\n之后此应用会自动解锁。",
        "打开 Kojalytics Launcher",
        "购买许可证 · kojalytics.com",
        "无法读取此计算机的设备 ID。",
        "找不到 Kojalytics Launcher 的文件夹。",
        "此计算机尚未激活许可证。",
        "保存的许可证无效。请在 Kojalytics Launcher 中重新激活。",
        "此许可证已在另一台计算机上激活。",
        "保存的试用无效。请在 Kojalytics Launcher 中重新开始。",
        "此试用已在另一台计算机上开始。",
        "此计算机的日期和时间不正确。请将其设置正确。",
        "你的 3 天免费试用已结束。",
    ]),
];

/// `msg` in the computer's language.
fn tr(msg: Msg) -> &'static str {
    let lang = lang();
    LANGS.iter().find(|(code, _)| *code == lang).unwrap_or(&LANGS[0]).1[msg as usize]
}

fn shop_url() -> &'static str {
    if lang() == "de" { SHOP_URL_DE } else { SHOP_URL_EN }
}

/// The computer's display language as one of the codes in [`LANGS`] ("en" for any other). Read once.
fn lang() -> &'static str {
    static LANG: OnceLock<&'static str> = OnceLock::new();
    LANG.get_or_init(|| lang_code(&system_language().unwrap_or_default()))
}

/// "de-DE" → "de", "pt-BR" → "pt", "zh-Hans-CN" → "zh"; "en" for languages without a translation.
fn lang_code(tag: &str) -> &'static str {
    let primary = tag.trim().split(['-', '_', '.']).next().unwrap_or_default().to_ascii_lowercase();
    LANGS.iter().map(|(code, _)| *code).find(|code| *code == primary).unwrap_or("en")
}

/// The first of the user's preferred languages (System Settings › General › Language & Region).
#[cfg(target_os = "macos")]
fn system_language() -> Option<String> {
    let out = std::process::Command::new("/usr/bin/defaults").args(["read", "-g", "AppleLanguages"]).output().ok()?;
    // `(\n    "de-DE",\n    en\n)`
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.split(|c: char| matches!(c, '(' | ')' | ',') || c.is_whitespace()).map(|s| s.trim_matches('"')).find(|s| !s.is_empty()).map(str::to_string)
}

/// The Windows display language: the first of the user's languages, else the regional format.
#[cfg(target_os = "windows")]
fn system_language() -> Option<String> {
    reg_value(r"HKCU\Control Panel\International\User Profile", "Languages")
        .or_else(|| reg_value(r"HKCU\Control Panel\International", "LocaleName"))
        // REG_MULTI_SZ comes back as `de-DE\0en-US`.
        .and_then(|v| v.split("\\0").next().map(str::to_string))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn system_language() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty() && s != "C" && s != "POSIX"))
}

struct State {
    licensed: bool,
    /// When a free trial ends (Unix seconds); `None` for a license.
    until: Option<u64>,
    reason: String,
    checked: Option<Instant>,
}

static STATE: Mutex<State> = Mutex::new(State { licensed: false, until: None, reason: String::new(), checked: None });

/// `true` when the app may show its documents; otherwise draws the lock screen into `ui`.
pub fn gate(ui: &mut egui::Ui) -> bool {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    // A trial ends while the app is open, too.
    if state.licensed && state.until.is_some_and(|until| unix_now() >= until) {
        state.licensed = false;
        state.checked = None;
    }
    if !state.licensed && state.checked.is_none_or(|t| t.elapsed() >= RECHECK) {
        match check() {
            Ok(until) => {
                state.licensed = true;
                state.until = until;
            }
            Err(e) => state.reason = e,
        }
        state.checked = Some(Instant::now());
    }
    if state.licensed {
        if state.until.is_some() {
            ui.ctx().request_repaint_after(Duration::from_secs(60));
        }
        return true;
    }
    let reason = state.reason.clone();
    drop(state);
    lock_screen(ui, &reason);
    ui.ctx().request_repaint_after(RECHECK);
    false
}

fn lock_screen(ui: &mut egui::Ui, reason: &str) {
    let rect = ui.max_rect();
    ui.painter().rect_filled(rect, 0.0, egui::Color32::from_rgb(0x0c, 0x0c, 0x12));
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space((rect.height() / 2.0 - 140.0).max(24.0));
            ui.label(egui::RichText::new("🔒").size(40.0));
            ui.add_space(12.0);
            let ended = reason == tr(Msg::TrialEnded);
            let title = if ended { tr(Msg::TrialEndedTitle) } else { tr(Msg::Title) };
            ui.label(egui::RichText::new(title).size(28.0).strong().color(egui::Color32::WHITE));
            ui.add_space(8.0);
            ui.label(egui::RichText::new(reason).color(egui::Color32::from_rgb(0xa5, 0xb4, 0xfc)));
            ui.add_space(14.0);
            ui.label(
                egui::RichText::new(if ended { tr(Msg::HowToBuy) } else { tr(Msg::HowToStart) })
                .color(egui::Color32::from_rgb(0xb4, 0xb4, 0xc4)),
            );
            ui.add_space(22.0);
            let accent = egui::Color32::from_rgb(0x63, 0x66, 0xf1);
            let open = egui::Button::new(egui::RichText::new(tr(Msg::OpenLauncher)).color(egui::Color32::WHITE).size(15.0)).fill(accent);
            if ui.add_sized([260.0, 36.0], open).clicked() {
                open_launcher(ui.ctx());
            }
            ui.add_space(8.0);
            if ui.add_sized([260.0, 32.0], egui::Button::new(tr(Msg::BuyLicense))).clicked() {
                ui.ctx().open_url(egui::OpenUrl::new_tab(shop_url()));
            }
        });
    });
}

fn open_launcher(ctx: &egui::Context) {
    #[cfg(target_os = "macos")]
    if std::process::Command::new("/usr/bin/open").args(["-b", LAUNCHER_BUNDLE_ID]).status().is_ok_and(|s| s.success()) {
        return;
    }
    #[cfg(target_os = "windows")]
    if let Some(exe) = launcher_exe() {
        if std::process::Command::new(exe).spawn().is_ok() {
            return;
        }
    }
    let _ = LAUNCHER_BUNDLE_ID;
    // No launcher installed (or on Linux): the shop page has the download.
    ctx.open_url(egui::OpenUrl::new_tab(shop_url()));
}

/// The Kojalytics Launcher's exe on Windows: in the folder its installer recorded, or its default.
#[cfg(target_os = "windows")]
fn launcher_exe() -> Option<std::path::PathBuf> {
    let recorded = reg_value(r"HKCU\Software\Kojalytics\Kojalytics Launcher", "InstallDir").map(std::path::PathBuf::from);
    let default = std::env::var_os("LOCALAPPDATA").map(|d| std::path::PathBuf::from(d).join("Programs").join("Kojalytics Launcher"));
    [recorded, default].into_iter().flatten().map(|d| d.join("artcraft-launcher.exe")).find(|p| p.is_file())
}

/// One registry value, read with reg.exe (`    Name    REG_SZ    value`).
#[cfg(target_os = "windows")]
fn reg_value(key: &str, name: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    // reg.exe is a console program: without CREATE_NO_WINDOW a console window flashes up.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("reg").args(["query", key, "/v", name]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.trim_start().starts_with(name))?;
    let value = line.split_once("REG_")?.1.split_once(char::is_whitespace)?.1.trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// `Ok(None)` with a license, `Ok(Some(end))` during a free trial, otherwise why not.
fn check() -> Result<Option<u64>, String> {
    let device = device_hash().ok_or(tr(Msg::NoDevice))?;
    let path = certificate_path().ok_or(tr(Msg::NoLauncherFolder))?;
    let license = std::fs::read_to_string(&path).ok().map(|cert| verify(&cert, &device, &PUBLIC_KEY));
    if let Some(Ok(())) = license {
        return Ok(None);
    }
    // The launcher saves a free trial's certificate next to the license.
    if let Ok(cert) = std::fs::read_to_string(path.with_file_name("trial.txt")) {
        return verify_trial(&cert, &device, &PUBLIC_KEY, unix_now()).map(Some);
    }
    match license {
        Some(Err(e)) => Err(e),
        _ => Err(tr(Msg::NotActivated).into()),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Where the Kojalytics Launcher keeps the certificate (its `Paths::data` / `license.txt`).
fn certificate_path() -> Option<std::path::PathBuf> {
    let home = || std::env::var_os("HOME").map(std::path::PathBuf::from);
    let data = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support/Kojalytics Launcher")
    } else if cfg!(target_os = "windows") {
        std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Kojalytics Launcher")
    } else {
        std::env::var_os("XDG_DATA_HOME").map(std::path::PathBuf::from).or_else(|| Some(home()?.join(".local/share")))?.join("artcraft-launcher")
    };
    Some(data.join("license.txt"))
}

/// SHA-256 of the machine id, as the launcher computes it. Read once: the lock screen checks again
/// every few seconds.
fn device_hash() -> Option<String> {
    static DEVICE: OnceLock<Option<String>> = OnceLock::new();
    DEVICE
        .get_or_init(|| {
            let id = machine_id()?;
            Some(Sha256::digest(format!("kojalytics-device:{id}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect())
        })
        .clone()
}

#[cfg(target_os = "macos")]
fn machine_id() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let id = line.rsplit('"').nth(1)?.trim().to_string();
    (!id.is_empty()).then_some(id)
}

#[cfg(target_os = "windows")]
fn machine_id() -> Option<String> {
    reg_value(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn verify(certificate: &str, device: &str, public_key: &[u8; 32]) -> Result<(), String> {
    let json = signed_json(certificate, public_key).ok_or(tr(Msg::InvalidLicense))?;
    if json["device"].as_str() != Some(device) {
        return Err(tr(Msg::OtherComputer).into());
    }
    Ok(())
}

/// A free trial's certificate: the end of the trial while it runs. Trial certificates name the
/// machine `trial_device`, so [`verify`] (and apps from before trials) never accept one as a license.
fn verify_trial(certificate: &str, device: &str, public_key: &[u8; 32], now: u64) -> Result<u64, String> {
    let invalid = tr(Msg::InvalidTrial);
    let json = signed_json(certificate, public_key).ok_or(invalid)?;
    if json["trial_device"].as_str() != Some(device) {
        return Err(tr(Msg::TrialOtherComputer).into());
    }
    let (Some(starts), Some(expires)) = (json["starts"].as_u64(), json["expires"].as_u64()) else { return Err(invalid.into()) };
    // A clock set back by more than a day before the trial began doesn't stretch it.
    if now + 86_400 < starts {
        return Err(tr(Msg::WrongClock).into());
    }
    if now >= expires {
        return Err(tr(Msg::TrialEnded).into());
    }
    Ok(expires)
}

/// The JSON payload of a certificate signed by Kojalytics (`payload.signature`, both base64url).
fn signed_json(certificate: &str, public_key: &[u8; 32]) -> Option<serde_json::Value> {
    let (payload, signature) = certificate.trim().split_once('.')?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
    VerifyingKey::from_bytes(public_key).ok()?.verify_strict(payload.as_bytes(), &signature).ok()?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn certificate(signer: &SigningKey, device: &str) -> String {
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"v":1,"license":"abc","hint":"STVWX","device":"{device}","issued":1792000000}}"#));
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes()))
    }

    #[test]
    fn accepts_only_a_kojalytics_certificate_for_this_device() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let public = signer.verifying_key().to_bytes();
        assert!(verify(&certificate(&signer, "dev1"), "dev1", &public).is_ok());
        assert!(verify(&certificate(&signer, "dev1"), "dev2", &public).is_err());
        assert!(verify(&certificate(&SigningKey::from_bytes(&[8; 32]), "dev1"), "dev1", &public).is_err());
        assert!(verify("garbage", "dev1", &public).is_err());
    }

    fn signed(signer: &SigningKey, json: &str) -> String {
        let payload = URL_SAFE_NO_PAD.encode(json);
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(signer.sign(payload.as_bytes()).to_bytes()))
    }

    #[test]
    fn a_trial_unlocks_this_device_until_it_ends_and_never_passes_as_a_license() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let public = signer.verifying_key().to_bytes();
        let trial = signed(&signer, r#"{"v":1,"trial":true,"trial_device":"dev1","starts":1000000,"expires":1259200,"issued":1000000}"#);
        assert_eq!(verify_trial(&trial, "dev1", &public, 1000100), Ok(1259200));
        assert_eq!(verify_trial(&trial, "dev1", &public, 1259200), Err(tr(Msg::TrialEnded).to_string()));
        assert!(verify_trial(&trial, "dev2", &public, 1000100).is_err());
        assert!(verify_trial(&trial, "dev1", &public, 1000000 - 2 * 86_400).is_err());
        assert!(verify_trial(&signed(&SigningKey::from_bytes(&[8; 32]), r#"{"trial_device":"dev1","starts":1,"expires":9999999999}"#), "dev1", &public, 2).is_err());
        assert!(verify(&trial, "dev1", &public).is_err());
        assert!(verify_trial(&certificate(&signer, "dev1"), "dev1", &public, 1000100).is_err());
    }

    #[test]
    fn the_lock_screen_speaks_the_computers_language() {
        assert_eq!(lang_code("de-DE"), "de");
        assert_eq!(lang_code("de_AT.UTF-8"), "de");
        assert_eq!(lang_code("pt-BR"), "pt");
        assert_eq!(lang_code("zh-Hans-CN"), "zh");
        assert_eq!(lang_code("ja"), "ja");
        assert_eq!(lang_code("it-IT"), "en");
        assert_eq!(lang_code(""), "en");
        // Every language says everything, and no message is left in English by mistake.
        for (code, msgs) in &LANGS {
            assert!(msgs.iter().all(|m| !m.trim().is_empty()), "{code}");
            if *code != "en" {
                assert_ne!(msgs[Msg::Title as usize], LANGS[0].1[Msg::Title as usize], "{code}");
            }
        }
        assert!(LANGS.iter().any(|(code, _)| *code == lang()));
    }

    #[test]
    #[ignore = "needs a license activated by the Kojalytics Launcher on this machine"]
    fn this_machine_is_licensed() {
        assert_eq!(check(), Ok(None));
    }

    #[test]
    fn the_built_in_key_and_this_machine_are_usable() {
        assert!(VerifyingKey::from_bytes(&PUBLIC_KEY).is_ok());
        assert_eq!(device_hash().map(|h| h.len()), Some(64));
        assert!(certificate_path().is_some_and(|p| p.ends_with("license.txt")));
    }
}
