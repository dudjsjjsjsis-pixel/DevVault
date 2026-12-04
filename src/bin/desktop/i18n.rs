//! Desktop copy and the local, non-secret language preference.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    Russian,
    English,
}

impl Language {
    pub const ALL: [Self; 2] = [Self::Russian, Self::English];

    pub fn name(self) -> &'static str {
        self.pick("Русский", "English")
    }

    fn code(self) -> &'static str {
        self.pick("ru", "en")
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "ru" => Some(Self::Russian),
            "en" => Some(Self::English),
            _ => None,
        }
    }

    pub fn load(path: &Path) -> Self {
        let mut value = String::new();
        let loaded = File::open(path).and_then(|file| file.take(5).read_to_string(&mut value));
        match loaded {
            Ok(0..=4) => Self::from_code(value.trim_ascii()).unwrap_or_default(),
            _ => Self::default(),
        }
    }

    pub fn save(self, path: &Path) -> io::Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        fs::create_dir_all(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        writeln!(temp, "{}", self.code())?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|err| err.error)?;
        Ok(())
    }

    pub fn pick<T>(self, russian: T, english: T) -> T {
        match self {
            Self::Russian => russian,
            Self::English => english,
        }
    }
}

// Every UI key has both translations. Format interpolated user data separately.
macro_rules! catalog {
    ($($(#[$attr:meta])* $key:ident: $ru:literal, $en:literal;)+) => {
        #[derive(Clone, Copy, Debug)]
        pub enum Text { $($(#[$attr])* $key,)+ }

        impl Language {
            pub fn text(self, key: Text) -> &'static str {
                match key { $($(#[$attr])* Text::$key => self.pick($ru, $en),)+ }
            }
        }
    };
}

catalog! {
    LocalVault: "Локальный сейф", "Local vault";
    VaultSection: "СЕЙФ", "VAULT";
    Offline: "Локально · без облака", "Offline · no cloud";
    Language: "Язык", "Language";
    LanguageNotSaved: "Язык не сохранён", "Language not saved";
    LanguageNotSavedHint: "Язык изменён, но настройку не удалось сохранить. После перезапуска она может сброситься.", "The language changed, but the setting could not be saved. It may reset after you restart.";
    Theme: "Тема приложения", "App theme";
    ThemeSystem: "Как в Windows", "Use Windows theme";
    ThemeLight: "Светлая", "Light";
    ThemeDark: "Тёмная", "Dark";
    LockVault: "Заблокировать сейф", "Lock vault";
    Open: "Открыть", "Open";
    Create: "Создать", "Create";
    Restore: "Восстановить", "Restore";
    ChangePassword: "Сменить пароль", "Change password";

    OpenVault: "Открыть сейф", "Open vault";
    OpenHint: "Пароли, токены и ключи остаются на этом компьютере.", "Passwords, tokens, and keys stay on this computer.";
    NewVault: "Новый сейф", "New vault";
    CreateHint: "Создай зашифрованный файл KDBX без аккаунта и облака.", "Create an encrypted KDBX file without an account or cloud storage.";
    CreateVault: "Создать сейф", "Create vault";
    RestoreHint: "DevVault проверит копию и создаст новый файл. Исходник не изменится.", "DevVault checks the backup and creates a new file. The backup stays unchanged.";
    RestoreToNew: "Восстановить в новый файл", "Restore to a new file";
    ChangeMaster: "Сменить мастер-пароль", "Change master password";
    ChangeMasterHint: "Записи и пропуска сохранятся. Для прежних резервных копий по-прежнему нужен старый пароль.", "Entries and passes stay in place. Older backups still need the old password.";
    SaveNewPassword: "Сохранить новый пароль", "Save new password";
    VaultSettings: "Параметры сейфа", "Vault settings";
    VaultFile: "Файл сейфа .kdbx", "Vault file (.kdbx)";
    BrowseFile: "Обзор…", "Browse…";
    #[cfg(windows)]
    SelectVaultFile: "Выбрать файл сейфа", "Choose a vault file";
    #[cfg(windows)]
    SelectNewVaultFile: "Выбрать путь для нового файла", "Choose a path for a new file";
    #[cfg(windows)]
    BrowseFailed: "Не удалось открыть диалог выбора файла.", "Could not open the file picker.";
    #[cfg(windows)]
    PathNotRepresentable: "Это имя файла нельзя ввести в поле пути.", "This file name cannot be entered in the path field.";
    NewVaultFile: "Новый файл сейфа .kdbx", "New vault file (.kdbx)";
    BackupFile: "Файл резервной копии .kdbx", "Backup file (.kdbx)";
    MasterPassword: "Мастер-пароль", "Master password";
    CurrentMaster: "Текущий мастер-пароль", "Current master password";
    BackupMaster: "Мастер-пароль резервной копии", "Backup master password";
    NewMaster: "Новый мастер-пароль (от 15 символов)", "New master password (15+ characters)";
    RepeatMaster: "Повтори мастер-пароль", "Repeat master password";
    RepeatNew: "Повтори новый пароль", "Repeat new password";
    NoRecovery: "Потерянный мастер-пароль восстановить нельзя.", "A lost master password cannot be recovered.";
    ValueHidden: "Значение скрыто", "Value hidden";

    Entries: "Записи", "Entries";
    EntriesHint: "Управляй записями сейфа. Значения ключей скрыты.", "Manage vault entries. Secret values are hidden.";
    VaultCount: "Хранилище", "Vault";
    SearchTitle: "Поиск по названию", "Search by title";
    NoEntries: "Записей пока нет", "No entries yet";
    NoMatches: "Ничего не найдено", "No matches";
    Untitled: "Без названия", "Untitled";
    Edit: "Изменить", "Edit";
    NewEntry: "Новая запись", "New entry";
    EditEntry: "Изменить запись", "Edit entry";
    EditEntryHint: "Связанные пропуска останутся. Новое значение они получат при следующем запуске.", "Linked passes stay in place and use the new value the next time you run them.";
    NewEntryHint: "Запись сохранится только в зашифрованном сейфе.", "The entry is stored only in the encrypted vault.";
    EntrySettings: "Параметры записи", "Entry details";
    Title: "Название", "Title";
    ExampleTitle: "Например, Telegram Bot", "e.g. Telegram Bot";
    CurrentValue: "Текущее значение", "Current value";
    RevealSecret: "Показать ключ", "Show secret";
    HideSecret: "Скрыть ключ", "Hide secret";
    NoStoredValue: "В записи нет сохранённого значения.", "This entry has no stored value.";
    ReplaceSecret: "Заменить секрет", "Replace secret";
    NewValue: "Новое значение", "New value";
    SecretType: "Пароль, токен или ключ", "Password, token, or key";
    KeepValue: "Ключ не изменится, если не включить замену.", "The value stays unchanged unless you choose to replace it.";
    SaveEntry: "Сохранить запись", "Save entry";
    Cancel: "Отмена", "Cancel";

    Passes: "Пропуска проектов", "Project passes";
    PassesHint: "Выбери, какой программе передать ключи. Каждый запуск требует подтверждения.", "Choose which secrets a program receives. Every launch requires approval.";
    NoPasses: "Нет сохранённых пропусков", "No saved passes";
    NoPassesHint: "Создай первый пропуск: укажи программу и выбери записи, которые она получит.", "Create a pass by selecting a program and the entries it can access.";
    NewPass: "Новый пропуск", "New pass";
    EditPass: "Изменить пропуск", "Edit pass";
    EditPassHint: "Пропуск сохраняется в зашифрованном сейфе. Сохранение не запускает программу.", "The pass is stored in the encrypted vault. Saving it does not start the program.";
    PassName: "Имя пропуска", "Pass name";
    GrantCount: "Разрешений", "Grants";
    Preview: "Предпросмотр", "Preview";
    Delete: "Удалить…", "Delete…";
    DeletePass: "Удалить пропуск", "Delete pass";
    DeletePassHint: "Записи и ключи останутся в сейфе.", "Entries and secrets stay in the vault.";
    SavePass: "Сохранить пропуск", "Save pass";
    ProgramPath: "Программа · полный путь к .exe", "Program · full path to .exe";
    WorkingDirectoryPath: "Рабочая папка · полный путь", "Working folder · full path";
    UseProgramFolder: "Использовать папку программы", "Use program folder";
    ArgumentsHint: "Одно поле на аргумент, без кавычек для пробелов. Не вводи сюда секреты.", "One field per argument. Don't add quotes around spaces or enter secrets here.";
    Remove: "Убрать", "Remove";
    AddArgument: "Добавить аргумент", "Add argument";
    Grants: "Разрешения", "Grants";
    GrantsHint: "Укажи имя переменной и запись сейфа. Значения ключей здесь не показываются.", "Specify a variable name and a vault entry. Secret values are hidden.";
    NoGrantsEntries: "В сейфе нет записей. Сначала добавь запись в разделе «Записи».", "There are no vault entries. Add one under Entries first.";
    GrantRow: "Ключ", "Grant";
    VariableName: "Имя переменной", "Variable name";
    ChooseEntry: "Выбрать запись сейфа", "Choose a vault entry";
    EntryUnavailable: "Запись недоступна — выбери другую", "Entry unavailable. Choose another.";
    AddGrant: "Добавить разрешение", "Add grant";

    PreviewHint: "Предпросмотр пропуска. Значения ключей не показываются.", "Pass preview. Secret values are hidden.";
    LaunchCommand: "Команда запуска", "Launch command";
    Program: "Программа", "Program";
    WorkingDirectory: "Рабочая папка", "Working folder";
    Arguments: "Аргументы", "Arguments";
    AllowedSecrets: "Разрешённые ключи", "Allowed secrets";
    SystemEnvironment: "Системное окружение", "System environment";
    OptionalEnvironment: "Дополнительное окружение", "Optional environment";
    OptionalEnvironmentHint: "Только для этого запуска. Отмеченные настройки Windows будут переданы программе вместе с разрешёнными ключами.", "For this run only. Selected Windows settings are passed to the program with the approved secrets.";
    EnvironmentWindowsOnly: "Дополнительное окружение доступно только в Windows.", "Optional host settings are only supported on Windows.";
    LaunchWarning: "Запущенная программа сможет прочитать и передать полученные ключи.", "The program can read and share the secrets it receives.";
    ApproveRun: "Разрешить и запустить", "Approve and run";

    Backups: "Резервные копии", "Backups";
    BackupsHint: "Копия включает записи и профили. Содержимое остаётся зашифрованным.", "A backup includes entries and passes. The contents stay encrypted.";
    NewBackup: "Новая копия", "New backup";
    BackupLocation: "Путь к новому файлу .kdbx", "Path to a new .kdbx file";
    BackupAdvice: "Храни хотя бы одну копию на другом диске. Для восстановления нужен мастер-пароль этой копии.", "Keep at least one backup on another drive. You'll need its master password to restore it.";
    SaveBackup: "Сохранить копию", "Save backup";

    PasswordChanged: "Мастер-пароль изменён. Создай резервную копию с новым паролем.", "Master password changed. Create a backup with the new password.";
    Restored: "Сейф восстановлен и открыт. Файл копии не изменён.", "Vault restored and opened. The backup file is unchanged.";
    Locked: "Сейф заблокирован", "Vault locked";
    IdleLocked: "Сейф заблокирован после 5 минут без действий", "Vault locked after 5 minutes of inactivity";
    EntrySaved: "Запись сохранена", "Entry saved";
    EntryNotSaved: "Не удалось сохранить запись. Открой сейф заново.", "Could not save the entry. Reopen the vault.";
    BackupSaved: "Зашифрованная копия сохранена", "Encrypted backup saved";
    BackupExists: "Файл уже существует. Выбери новое имя для копии.", "The file already exists. Choose a new name for the backup.";
    BackupNotSaved: "Копия не создана.", "Could not create the backup.";
    PassSaved: "Пропуск сохранён", "Pass saved";
    PassDeleted: "Пропуск удалён. Записи остались в сейфе.", "Pass deleted. Entries are still in the vault.";
    PassNotSaved: "Изменение пропуска не сохранено. Открой сейф заново.", "Could not save the pass change. Reopen the vault.";
    PreviewFailed: "Предпросмотр недоступен.", "Preview unavailable.";
    Started: "Программа запущена с выбранными ключами", "Program started with the selected secrets";
    RunCancelled: "Запуск отменён.", "Launch cancelled.";

    PasswordMismatch: "Мастер-пароли не совпадают.", "The master passwords don't match.";
    NewPasswordMismatch: "Новый пароль и его повтор не совпадают.", "The new passwords don't match.";
    BadPasswordOrVault: "Неверный мастер-пароль или недействительная база KDBX 4.", "Wrong master password or invalid KDBX 4 vault.";
    WeakPassword: "Мастер-пароль должен содержать не менее 15 символов.", "The master password must be at least 15 characters long.";
    SamePassword: "Новый пароль совпадает с текущим.", "Choose a password different from the current one.";
    InvalidVaultPath: "Укажи обычный файл .kdbx в существующей папке.", "Choose a regular .kdbx file in an existing folder.";
    VaultExists: "Файл уже существует. Выбери другой путь.", "The file already exists. Choose another path.";
    VaultBusy: "Сейф сохраняется в другом окне DevVault. Попробуй ещё раз.", "Another DevVault instance is saving the vault. Try again.";
    VaultChanged: "База изменилась на диске. Открой сейф заново.", "The vault changed on disk. Reopen it to continue.";
    VaultTooLarge: "Размер сейфа превышает 16 МиБ.", "The vault exceeds 16 MiB.";
    CannotEncode: "Не удалось зашифровать сейф для сохранения.", "Could not encrypt the vault for saving.";
    InvalidEntry: "Проверь название и значение. Если меняешь секрет, введи его заново.", "Check the title and value. If you're changing the secret, enter it again.";
    MissingEntry: "Запись отсутствует или перемещена в корзину.", "The entry is missing or in the recycle bin.";
    VaultIo: "Ошибка работы с файлом сейфа", "Vault file error";

    ChooseGrantEntries: "Выбери запись сейфа для каждого разрешения.", "Choose a vault entry for each grant.";
    InvalidPassName: "Имя: до 64 символов, строчные латинские буквы, цифры, дефис и подчёркивание. Начни с буквы или цифры.", "Use up to 64 characters: lowercase ASCII letters, digits, hyphens, or underscores. Start with a letter or digit.";
    PassExists: "Пропуск с таким именем уже есть.", "A pass with that name already exists.";
    PassNotFound: "Пропуск не найден.", "Pass not found.";
    InvalidPassData: "Данные пропусков повреждены или созданы более новой версией. Они не изменены.", "The pass data is invalid or uses a newer format. It was not changed.";
    PassLimit: "Достигнут предел размера или числа пропусков.", "The size or number limit for passes has been reached.";
    UnicodeRequired: "Пути и аргументы должны быть текстом Unicode.", "Paths and arguments must be valid Unicode.";

    NoGrants: "Выбери хотя бы одну запись сейфа.", "Choose at least one vault entry.";
    AbsolutePaths: "Укажи полные пути к программе и рабочей папке.", "Enter full paths to the program and working folder.";
    InvalidProgram: "Выбери существующий исполняемый файл (.exe на Windows).", "Choose an existing executable (.exe on Windows).";
    InvalidDirectory: "Рабочая папка должна быть существующей папкой.", "Choose an existing working folder.";
    InvalidArguments: "Аргументы не могут содержать нулевой символ.", "Arguments must not contain NUL characters.";
    InvalidVariable: "Переменная: до 128 символов, заглавные латинские буквы, цифры и подчёркивание. Не начинай с цифры.", "Use up to 128 characters: uppercase ASCII letters, digits, or underscores. Don't start with a digit.";
    ReservedVariable: "SYSTEMROOT зарезервирована для Windows.", "SYSTEMROOT is reserved for Windows.";
    MissingGrantEntry: "Запись удалена или в корзине. Выбери другую.", "The entry is missing or in the recycle bin. Choose another.";
    LaunchIo: "Не удалось открыть программу или рабочую папку", "Could not open the program or working folder";
    ApprovalChanged: "Параметры запуска изменились. Открой предпросмотр заново.", "Launch settings changed. Open the preview again.";
    IoNotFound: "файл или папка не найдены", "file or folder not found";
    IoPermission: "доступ запрещён", "access denied";
    IoExists: "файл уже существует", "the file already exists";
    IoNotDirectory: "путь не ведёт к папке", "the path is not a folder";
    IoInvalid: "недопустимый путь или параметр", "invalid path or option";
    IoOther: "системная операция не выполнена", "system operation failed";
    OsCode: "код ОС", "OS code";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_or_unreadable_preference_falls_back_to_russian() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("language.txt");
        assert_eq!(Language::load(&path), Language::Russian);
        for data in [b"zz\n".as_slice(), b"\xff", b"en   extra"] {
            fs::write(&path, data).unwrap();
            assert_eq!(Language::load(&path), Language::Russian);
        }
        assert_eq!(Language::load(dir.path()), Language::Russian);
    }
}
