package org.opensecretmanager.app

import android.app.LocaleManager
import android.content.Context
import android.os.Build
import android.os.LocaleList
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import java.util.Locale

/** Language preference stored on this phone (defaults to the system or per-app language). */
enum class AppLanguage(val code: String) {
    AUTO("auto"),
    EN("en"),
    KO("ko"),
    ;

    companion object {
        fun fromCode(code: String?): AppLanguage = entries.firstOrNull { it.code == code } ?: AUTO
    }
}

/**
 * Zero-dependency localization for Android screens, notices, and error text.
 * Follows Android's system / Per-App Language automatically when set to [AppLanguage.AUTO],
 * or uses an explicit override chosen in Settings.
 */
object I18n {
    private const val PREFERENCES = "settings"
    private const val KEY = "app-language"

    var preference by mutableStateOf(AppLanguage.AUTO)
        private set

    fun load(context: Context) {
        val stored = AppLanguage.fromCode(
            context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getString(KEY, null),
        )
        if (stored == AppLanguage.AUTO && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val locales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
            val tag = if (locales != null && !locales.isEmpty) locales[0]?.language?.lowercase(Locale.ROOT) else null
            preference = when (tag) {
                "ko" -> AppLanguage.KO
                "en" -> AppLanguage.EN
                else -> AppLanguage.AUTO
            }
        } else {
            preference = stored
        }
    }

    fun set(context: Context, choice: AppLanguage) {
        preference = choice
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit().apply {
            if (choice == AppLanguage.AUTO) remove(KEY) else putString(KEY, choice.code)
        }.apply()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val manager = context.getSystemService(LocaleManager::class.java)
            manager?.applicationLocales = when (choice) {
                AppLanguage.AUTO -> LocaleList.getEmptyLocaleList()
                AppLanguage.EN -> LocaleList.forLanguageTags("en")
                AppLanguage.KO -> LocaleList.forLanguageTags("ko")
            }
        }
    }

    /** Active ISO-639 language code (`"en"` or `"ko"`) outside Composition. */
    fun activeLanguage(systemLocale: Locale = Locale.getDefault()): String = when (preference) {
        AppLanguage.EN -> "en"
        AppLanguage.KO -> "ko"
        AppLanguage.AUTO -> if (systemLocale.language.equals("ko", ignoreCase = true)) "ko" else "en"
    }

    /** Formats [english] into the active language, substituting `{name}` placeholders. */
    fun format(english: String, vararg args: Pair<String, Any>, language: String = activeLanguage()): String {
        val template = if (language == "ko") KO[english] ?: english else english
        if (args.isEmpty()) return template
        var result = template
        for ((name, value) in args) {
            result = result.replace("{$name}", value.toString())
        }
        return result
    }

    internal val KO: Map<String, String> = mapOf(
        // Top bar, navigation & general actions
        "History" to "기록",
        "Recently deleted" to "최근 삭제됨",
        "Change password" to "비밀번호 변경",
        "Import FIDO CXF" to "FIDO CXF 가져오기",
        "Export as FIDO CXF" to "FIDO CXF로 내보내기",
        "Settings" to "설정",
        "New item" to "새 항목",
        "Edit item" to "항목 편집",
        "Cancel" to "취소",
        "Save" to "저장",
        "Lock" to "잠금",
        "+  New item" to "+  새 항목",
        "Opening…" to "여는 중…",
        "‹ All items" to "‹ 모든 항목",
        "‹ Settings" to "‹ 설정",
        "Copy" to "복사",
        "Edit" to "편집",
        "Delete…" to "삭제…",
        "Delete" to "삭제",
        "Keep" to "유지",
        "Remove" to "제거",
        "Restore" to "복원",
        "Done" to "완료",
        "Verify" to "확인",
        "Continue" to "계속",
        "Show" to "표시",
        "Hide" to "숨기기",
        "Generate" to "생성",
        "Options" to "옵션",
        "Close options" to "옵션 닫기",
        "Clear" to "지우기",
        "On" to "켜짐",
        "Off" to "꺼짐",
        "I understand" to "이해했습니다",
        "Search" to "검색",

        // Removed / unreadable / pending save
        "This phone was removed from the vault" to "이 휴대폰은 볼트에서 제거되었습니다",
        "Your other devices moved to a new key that this phone never received. What it already held stays readable here." to "다른 기기들이 이 휴대폰이 받지 못한 새 키로 전환했습니다. 기존 데이터는 계속 읽을 수 있습니다.",
        "The vault on this phone cannot be opened" to "이 휴대폰의 볼트를 열 수 없습니다",
        "A login from {from} is waiting to be saved" to "{from}의 로그인이 저장 대기 중입니다",
        "You chose Save, but Android did not open the save screen. The login is kept in this app's memory for up to {minutes} minutes, and nowhere else." to "저장을 선택했지만 Android가 저장 화면을 열지 못했습니다. 로그인은 최대 {minutes}분 동안 이 앱의 메모리에만 임시 보관됩니다.",
        "Save it" to "저장",
        "Discard" to "버리기",

        // Join & QR scanning
        "Without the camera, paste the invitation instead" to "카메라 없이 초대 코드를 붙여 넣어 주세요",
        "The camera could not be started · paste the invitation instead" to "카메라를 시작할 수 없습니다 · 초대 코드를 붙여 넣어 주세요",
        "Join your vault" to "볼트에 참여하기",
        "On your computer, open Devices, choose Invite a device, and pick a phone. Scan the QR code it shows, or paste the invitation here." to "컴퓨터에서 기기 메뉴를 열고 ‘기기 초대’에서 휴대폰을 선택하세요. 표시되는 QR 코드를 스캔하거나 초대 코드를 여기에 붙여 넣으세요.",
        "On your computer, open Devices, choose Invite a device, and pick a phone. Paste the invitation here." to "컴퓨터에서 기기 메뉴를 열고 ‘기기 초대’에서 휴대폰을 선택하세요. 초대 코드를 여기에 붙여 넣으세요.",
        "Scan the QR code" to "QR 코드 스캔",
        "Invitation" to "초대 코드",
        "Compare the codes" to "코드 비교",
        "Your computer shows a code too. Continue only if they are identical." to "컴퓨터에도 코드가 표시됩니다. 두 코드가 완전히 같을 때만 계속하세요.",
        "This phone's password: at least 12 characters. Your other devices keep their own." to "이 휴대폰 비밀번호(12자 이상). 다른 기기는 각자의 비밀번호를 유지합니다.",
        "New password for this phone" to "이 휴대폰의 새 비밀번호",
        "The same again" to "비밀번호 다시 입력",
        "Codes match · join" to "코드 일치 · 참여",
        "They differ" to "다릅니다",
        "Point the camera at the QR code on your computer." to "컴퓨터 화면의 QR 코드에 카메라를 비추세요.",
        "That QR code is not an invitation" to "초대 QR 코드가 아닙니다",
        "Scan 2FA QR code" to "2단계 인증 QR 코드 스캔",
        "Point the camera at the site's 2FA QR code." to "사이트의 2단계 인증 QR 코드에 카메라를 비추세요.",
        "That QR code is not a one-time code" to "일회용 코드 QR이 아닙니다",

        // Password change & unlock
        "Current password" to "현재 비밀번호",
        "New password, at least 12 characters" to "새 비밀번호 (12자 이상)",
        "New password again" to "새 비밀번호 확인",
        "Use at least 12 characters" to "12자 이상 입력하세요",
        "The two passwords differ" to "두 비밀번호가 일치하지 않습니다",
        "Only this phone's password changes: your other devices keep their own, and the recovery key opens the vault as before. Unlocking with a fingerprint is turned off, to be turned on again at the next unlock." to "이 휴대폰의 비밀번호만 변경됩니다. 다른 기기는 기존 비밀번호를 유지하며 복구 키도 그대로 작동합니다. 지문 잠금 해제는 해제되며 다음 잠금 해제 때 다시 켤 수 있습니다.",
        "Vault locked" to "볼트 잠김",
        "Enter this phone's password to open your vault." to "볼트를 열려면 이 휴대폰의 비밀번호를 입력하세요.",
        "This phone's password" to "이 휴대폰의 비밀번호",
        "Unlock with a fingerprint next time" to "다음부터 지문으로 잠금 해제",
        "Unlock" to "잠금 해제",
        "Use a fingerprint" to "지문 사용",
        "Unlock the vault" to "볼트 잠금 해제",
        "Use the password" to "비밀번호 사용",
        "Not now" to "나중에",
        "Too many tries with a fingerprint · use the password" to "지문 시도 횟수를 초과했습니다 · 비밀번호를 사용하세요",
        "Unlock with the password once: the fingerprints on this phone changed" to "이 휴대폰의 지문이 변경되었습니다 · 비밀번호로 한 번 잠금을 해제하세요",

        // Filters, search & list
        "All" to "전체",
        "Favorites" to "즐겨찾기",
        "Logins" to "로그인",
        "Cards" to "카드",
        "Notes" to "메모",
        "Needs attention" to "주의 필요",
        "Identities" to "신원 정보",
        "Search {count} items" to "{count}개 항목 검색",
        "Search items" to "항목 검색",
        "Nothing here yet" to "아직 항목이 없습니다",
        "Nothing needs attention" to "주의가 필요한 항목이 없습니다",
        "No match" to "일치하는 항목 없음",
        "Add an item, or sync with your computer." to "항목을 추가하거나 컴퓨터와 동기화하세요.",
        "By what this checks: short, one kind of character, common, its own name, or shared." to "검사 기준: 짧은 길이, 단일 문자 종류, 흔한 비밀번호, 항목 이름 포함, 중복 사용.",
        "Try another word or filter." to "다른 검색어나 필터를 사용해 보세요.",
        "Needs a decision on your computer" to "컴퓨터에서 충돌 해결 필요",
        "Favorite" to "즐겨찾기",
        "passkey" to "패스키",
        "{count} passkeys" to "패스키 {count}개",
        "Card" to "카드",

        // Settings
        "Vault" to "볼트",
        "Bring back what any device deleted" to "다른 기기에서 삭제된 항목 복원",
        "Bring in logins, passkeys, cards, and IDs from a CXF JSON file" to "CXF JSON 파일에서 로그인·패스키·카드·신원 정보 가져오기",
        "Save an unencrypted FIDO CXF 1.0 JSON copy" to "암호화되지 않은 FIDO CXF 1.0 JSON 사본 저장",
        "Change this phone's password" to "이 휴대폰의 비밀번호 변경",
        "Security" to "보안",
        "Language" to "언어",
        "Automatic (system)" to "자동 (시스템 언어)",
        "Lock once the app is left or the screen is off" to "앱을 벗어나거나 화면이 꺼질 때 잠금",
        "At once" to "즉시",
        "After 1 minute" to "1분 후",
        "After 1 hour" to "1시간 후",
        "After {hours} hours" to "{hours}시간 후",
        "After {minutes} minutes" to "{minutes}분 후",
        "Filling and syncing" to "자동 입력 및 동기화",
        "Sync now and then while the app is closed" to "앱이 닫혀 있을 때도 주기적으로 동기화",
        "Fill logins in other apps" to "다른 앱에서 로그인 자동 입력",
        "Choose this app as Android's autofill service" to "이 앱을 Android 자동 입력 서비스로 선택",
        "Fill the ID and the password together, in apps that show them to autofill one at a time" to "아이디와 비밀번호를 한 번에 하나씩만 노출하는 앱에서도 둘 다 채우기",
        "Turned on in Android's accessibility settings, as \"{label}\". Android may first say the setting is restricted for an app installed from a file: allow it in this app's App info, in the ⋮ menu." to "Android 접근성 설정에서 \"{label}\"을(를) 켜세요. 파일로 설치한 앱의 제한 설정 안내가 나오면 앱 정보의 ⋮ 메뉴에서 제한된 설정을 허용하세요.",

        // Rows changed banner
        "Something in this vault's file was taken out or changed" to "볼트 파일의 일부가 삭제되거나 변경되었습니다",
        "Since this phone last wrote to it, something outside the app removed or changed records in the vault's file: an item, an edit, or a device's keys. Your other devices send back what they have at the next sync." to "마지막 저장 이후 앱 외부에서 볼트 파일의 항목, 편집 내역 또는 기기 키를 제거하거나 변경했습니다. 다음 동기화 시 다른 기기가 데이터를 다시 전송합니다.",

        // Item detail & fields
        "Two devices changed this at once. Choose which version to keep on your computer." to "두 기기에서 동시에 변경되었습니다. 컴퓨터에서 유지할 버전을 선택하세요.",
        "Worth changing this password" to "비밀번호 변경 권장",
        "Cardholder name" to "카드 소유자 이름",
        "Number" to "번호",
        "Expires" to "만료일",
        "Security code" to "보안 코드",
        "Brand" to "브랜드",
        "Name" to "이름",
        "Company" to "회사",
        "Email" to "이메일",
        "Phone" to "전화번호",
        "Address" to "주소",
        "Social security number" to "주민등록번호 / SSN",
        "Passport number" to "여권 번호",
        "License number" to "면허 번호",
        "Username" to "사용자 이름",
        "Password" to "비밀번호",
        "Website" to "웹사이트",
        "Passkey for {rpId}" to "{rpId} 패스키",
        "Tags" to "태그",
        "History: every version, and which device made it" to "기록: 모든 버전 및 작성 기기 보기",
        "Delete {title}?" to "{title}을(를) 삭제할까요?",
        "It is deleted on all your devices. Its earlier versions stay in the vault's history and in backups." to "모든 기기에서 삭제됩니다. 이전 버전은 볼트 기록과 백업에 남습니다.",
        "Remove this passkey?" to "이 패스키를 제거할까요?",
        "It is removed on all your devices, and you will no longer sign in to {rpId} with it. Its key stays in this item's history and in backups." to "모든 기기에서 제거되며 더 이상 이 패스키로 {rpId}에 로그인할 수 없습니다. 키는 항목 기록과 백업에 남습니다.",
        "No account name" to "계정 이름 없음",
        "{account} · made {date}" to "{account} · 생성일 {date}",
        "One-time code" to "일회용 코드",
        "{seconds}s" to "{seconds}초",

        // History & Deleted
        "Deleted the item" to "항목을 삭제함",
        "Made the item" to "항목을 생성함",
        "Settled a conflict between versions" to "버전 간 충돌을 해결함",
        "Changed {fields}" to "변경됨: {fields}",
        "Saved without a change" to "변경 없이 저장됨",
        "Newest first. Restoring a version makes it the newest; the others stay. Each time is by the clock of the device that saved the version; versions saved before times were kept have none." to "최신순입니다. 이전 버전을 복원하면 최신 버전으로 저장되며 기존 버전도 유지됩니다. 시각은 저장한 기기의 시계를 따릅니다.",
        "Items in conflict are restored on your computer." to "충돌 중인 항목은 컴퓨터에서 복원할 수 있습니다.",
        "This phone" to "이 휴대폰",
        "Device {device}" to "기기 {device}",
        "CURRENT" to "현재",
        "Time not recorded" to "시각 기록 없음",
        "Restore this version…" to "이 버전 복원…",
        "Restore this version?" to "이 버전을 복원할까요?",
        "It becomes the newest version on all your devices. The current one stays in the history." to "모든 기기에서 최신 버전이 되며 현재 버전은 기록에 남습니다.",
        "Keep the current" to "현재 버전 유지",
        "Nothing has been deleted." to "삭제된 항목이 없습니다.",
        "Deleted on any of your devices, most recently first. Restoring one brings it back on all of them, as it was before it was deleted." to "모든 기기에서 삭제된 항목이 최신순으로 표시됩니다. 복원하면 삭제 전 상태로 모든 기기에 되살아납니다.",
        "Empty trash…" to "휴지통 비우기…",
        "Empty trash" to "휴지통 비우기",
        "Deleted on {where}{time}" to "{where}에서 삭제됨{time}",
        "this phone" to "이 휴대폰",
        "device {device}" to "기기 {device}",
        "Identities are restored on your computer." to "신원 정보는 컴퓨터에서 복원할 수 있습니다.",
        "Remove from Recently deleted?" to "최근 삭제됨에서 제거할까요?",
        "Remove {title} from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity." to "모든 기기의 최근 삭제됨에서 {title}을(를) 제거할까요? 동기화 무결성을 위해 서명된 기록은 볼트 로그와 백업에 암호화되어 남습니다.",
        "Empty Recently deleted?" to "최근 삭제됨을 비울까요?",
        "Remove all {count} item from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity." to "모든 기기의 최근 삭제됨에서 항목 {count}개를 제거할까요? 동기화 무결성을 위해 서명된 기록은 볼트 로그와 백업에 암호화되어 남습니다.",
        "Remove all {count} items from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity." to "모든 기기의 최근 삭제됨에서 항목 {count}개를 모두 제거할까요? 동기화 무결성을 위해 서명된 기록은 볼트 로그와 백업에 암호화되어 남습니다.",

        // CXF Import / Export
        "{count} login" to "로그인 {count}개",
        "{count} logins" to "로그인 {count}개",
        "{count} secure note" to "보안 메모 {count}개",
        "{count} secure notes" to "보안 메모 {count}개",
        "{count} card" to "카드 {count}개",
        "{count} cards" to "카드 {count}개",
        "{count} identity" to "신원 정보 {count}개",
        "{count} identities" to "신원 정보 {count}개",
        "{count} item" to "항목 {count}개",
        "{count} items" to "항목 {count}개",
        "Choose a FIDO Credential Exchange (CXF 1.0) JSON file exported from another password manager. It is read on this phone and nothing is added until you confirm." to "다른 비밀번호 관리자에서 내보낸 FIDO Credential Exchange(CXF 1.0) JSON 파일을 선택하세요. 이 휴대폰에서만 읽으며 확인하기 전까지 추가되지 않습니다.",
        "Choose FIDO CXF file" to "FIDO CXF 파일 선택",
        "{items} to add{kinds}{passkeys}" to "추가할 {items}{kinds}{passkeys}",
        " · {count} passkey" to " · 패스키 {count}개",
        " · {count} passkeys" to " · 패스키 {count}개",
        " · {count} passkey omitted" to " · 패스키 {count}개 제외",
        " · {count} passkeys omitted" to " · 패스키 {count}개 제외",
        "{count} looks like an item already in your vault (same website and username). They are added all the same." to "{count}개는 이미 볼트에 있는 항목(같은 웹사이트·사용자 이름)과 유사합니다. 그래도 함께 추가됩니다.",
        "{count} look like items already in your vault (same website and username). They are added all the same." to "{count}개는 이미 볼트에 있는 항목(같은 웹사이트·사용자 이름)과 유사합니다. 그래도 함께 추가됩니다.",
        "{count} entry was skipped:" to "항목 {count}건을 건너뛰었습니다:",
        "{count} entries were skipped:" to "항목 {count}건을 건너뛰었습니다:",
        "Entry {row}: {message}" to "항목 {row}: {message}",
        "and {count} more" to "외 {count}건 더 있음",
        "The export holds your secrets unencrypted. After importing, delete the file and empty your phone's trash." to "내보내기 파일에는 비밀 정보가 암호화되지 않은 상태로 들어 있습니다. 가져온 뒤 파일을 삭제하고 휴지통을 비우세요.",
        "Add {items}" to "{items} 추가",
        "Choose another file" to "다른 파일 선택",
        "Unencrypted file" to "암호화되지 않은 파일",
        "FIDO CXF JSON stores passwords, one-time codes, card numbers, government IDs, custom fields, and passkey private keys without encryption. Move it directly to the other app, then delete the file and empty the trash." to "FIDO CXF JSON은 비밀번호, 일회용 코드, 카드 번호, 신분증 번호, 사용자 정의 필드, 패스키 개인 키를 암호화 없이 저장합니다. 다른 앱으로 옮긴 즉시 파일을 삭제하고 휴지통을 비우세요.",
        "Exports all live items (excluding Recently deleted) directly from native storage. For encrypted backups with history, use Back up on your computer." to "최근 삭제됨을 제외한 모든 활성 항목을 네이티브 저장소에서 직접 내보냅니다. 전체 기록이 포함된 암호화 백업은 컴퓨터의 백업 기능을 사용하세요.",
        "Include passkey private keys" to "패스키 개인 키 포함",
        "Confirm this phone's password" to "이 휴대폰의 비밀번호 확인",
        "Exported as FIDO CXF" to "FIDO CXF로 내보냄",
        "Export another copy" to "다른 사본 내보내기",
        "Choose where to export" to "내보낼 위치 선택",

        // Editor & Generator
        "Without the camera, paste the secret or otpauth:// URI instead" to "카메라 없이 시크릿 또는 otpauth:// URI를 붙여 넣어 주세요",
        "2FA QR code scanned · save to apply" to "2단계 인증 QR 코드가 스캔되었습니다 · 저장하여 적용하세요",
        "The camera could not be started · paste the secret instead" to "카메라를 시작할 수 없습니다 · 시크릿을 직접 붙여 넣어 주세요",
        "Another device changed this item while you edited it" to "편집하는 동안 다른 기기에서 이 항목을 변경했습니다",
        "It changed its {fields}. What you typed is kept, on top of the item as it is now; nothing is saved until you save." to "변경된 항목: {fields}. 입력한 내용은 최신 항목 위에 유지되며 저장하기 전까지 반영되지 않습니다.",
        "Login" to "로그인",
        "Secure note" to "보안 메모",
        "Identity" to "신원 정보",
        "Title" to "제목",
        "Unchanged" to "변경 안 함",
        "Unchanged (•••• {ending})" to "변경 안 함 (•••• {ending})",
        "Made for this item with the generator's choice. Type over it, or clear it." to "생성기 설정으로 이 항목용 비밀번호를 만들었습니다. 직접 덮어쓰거나 지울 수 있습니다.",
        "Left blank, the password stays as it is" to "비워 두면 기존 비밀번호가 유지됩니다",
        "One-time code secret" to "일회용 코드 시크릿",
        "Base32 secret or otpauth:// URI (optional)" to "Base32 시크릿 또는 otpauth:// URI (선택)",
        "Left blank, the one-time code stays as it is" to "비워 두면 기존 일회용 코드가 유지됩니다",
        "Remove the one-time code" to "일회용 코드 제거",
        "Tags (comma-separated)" to "태그 (쉼표로 구분)",
        "Custom fields" to "사용자 정의 필드",
        "+ Add field" to "+ 필드 추가",
        "Field name" to "필드 이름",
        "Value (unchanged if blank)" to "값 (비워 두면 유지)",
        "Value" to "값",
        "Left blank, the number stays as it is" to "비워 두면 기존 번호가 유지됩니다",
        "This number fails a card number's check: a digit may be mistyped. It is saved as typed." to "카드 번호 유효성 검사에 실패했습니다. 숫자를 잘못 입력했을 수 있지만 입력한 그대로 저장됩니다.",
        "Expiry month" to "만료 월",
        "Expiry year" to "만료 연도",
        "Left blank, the security code stays as it is" to "비워 두면 기존 보안 코드가 유지됩니다",
        "Remove the security code" to "보안 코드 제거",
        "Prefix (Mr / Ms / Dr)" to "호칭 (Mr / Ms / Dr)",
        "First name" to "이름",
        "Middle name" to "중간 이름",
        "Last name" to "성",
        "Address line 1" to "주소 1",
        "Address line 2" to "주소 2",
        "Address line 3" to "주소 3",
        "City" to "도시",
        "State or province" to "시/도",
        "Postal code" to "우편번호",
        "Country" to "국가",
        "Left blank, the stored value stays as it is" to "비워 두면 저장된 값이 유지됩니다",
        "Remove {label}" to "{label} 제거",
        "Passphrase" to "암호구",
        "Words {count}" to "단어 {count}개",
        "Hyphen" to "하이픈",
        "Period" to "마침표",
        "Underscore" to "밑줄",
        "Space" to "공백",
        "None" to "없음",
        "Capitalize" to "첫 글자 대문자",
        "Include a number" to "숫자 포함",
        "Length {length}" to "길이 {length}자",
        "Avoid look-alikes: l I 1 O 0" to "혼동하기 쉬운 문자 제외: l I 1 O 0",

        // SyncLine
        "Offline" to "오프라인",
        "Syncing…" to "동기화 중…",
        "Removed from the vault" to "볼트에서 제거됨",
        "Last sync failed" to "마지막 동기화 실패",
        "Synced {when}" to "동기화됨: {when}",
        "Not synced yet" to "아직 동기화되지 않음",
        " · {count} other device" to " · 다른 기기 {count}대",
        " · {count} other devices" to " · 다른 기기 {count}대",
        "Sync now" to "지금 동기화",

        // Attention & VaultSession notices / errors
        "is short" to "길이가 짧습니다",
        "uses one kind of character" to "한 종류의 문자만 사용합니다",
        "is a common one" to "흔한 비밀번호입니다",
        "holds this item's own name" to "항목 이름을 포함하고 있습니다",
        "The password {reasons}." to "비밀번호 주의: {reasons}.",
        "The password is also used by another login." to "이 비밀번호는 다른 로그인에서도 사용 중입니다.",
        "Something went wrong on this phone · {detail}" to "이 휴대폰에서 오류가 발생했습니다 · {detail}",
        "Verifying…" to "확인 중…",
        "Waiting for your other devices to add this phone…" to "다른 기기가 이 휴대폰을 추가하기를 기다리는 중…",
        "Saving…" to "저장 중…",
        "Restoring…" to "복원 중…",
        "Removing…" to "제거 중…",
        "Emptying trash…" to "휴지통 비우는 중…",
        "Importing…" to "가져오는 중…",
        "Preparing export…" to "내보내기 준비 중…",
        "Writing export…" to "내보내기 저장 중…",
        "Joined · the vault arrives as it syncs" to "참여 완료 · 동기화되면서 볼트가 도착합니다",
        "Item created" to "항목이 생성되었습니다",
        "Changes saved" to "변경 사항이 저장되었습니다",
        "Changed on another device meanwhile · your changes are kept" to "그사이 다른 기기에서 변경되었습니다 · 입력한 변경 사항은 유지됩니다",
        "Item deleted" to "항목이 삭제되었습니다",
        "Passkey removed" to "패스키가 제거되었습니다",
        "Version restored" to "버전이 복원되었습니다",
        "Changing the password…" to "비밀번호 변경 중…",
        "That is not this phone's current password · nothing was changed" to "이 휴대폰의 현재 비밀번호가 아닙니다 · 아무것도 변경되지 않았습니다",
        "Password changed · turn on the fingerprint again at the next unlock" to "비밀번호가 변경되었습니다 · 다음 잠금 해제 시 지문을 다시 켜세요",
        "Password changed" to "비밀번호가 변경되었습니다",
        "{title} restored" to "{title}이(가) 복원되었습니다",
        "{title} removed from Recently deleted" to "{title}이(가) 최근 삭제됨에서 제거되었습니다",
        "Recently deleted is already empty" to "최근 삭제됨이 이미 비어 있습니다",
        "{items} removed from Recently deleted" to "{items}이(가) 최근 삭제됨에서 제거되었습니다",
        "That file is too large to import (maximum 128 MiB)" to "파일이 너무 커서 가져올 수 없습니다 (최대 128 MiB)",
        "Imported {items}" to "{items}을(를) 가져왔습니다",
        "That is not this phone's current password · nothing was exported" to "이 휴대폰의 현재 비밀번호가 아닙니다 · 아무것도 내보내지 않았습니다",
        "Exported {items} as FIDO CXF" to "{items}을(를) FIDO CXF로 내보냈습니다",
        "Username copied" to "사용자 이름이 복사되었습니다",
        "Password copied · cleared in 30 seconds" to "비밀번호 복사됨 · 30초 후 클립보드에서 삭제됩니다",
        "Code copied · cleared in 30 seconds" to "코드 복사됨 · 30초 후 클립보드에서 삭제됩니다",
        "{name} copied · cleared in 30 seconds" to "{name} 복사됨 · 30초 후 클립보드에서 삭제됩니다",
        "That login changed since this screen read it · choose again" to "이 화면을 연 이후 로그인이 변경되었습니다 · 다시 선택하세요",
        "The vault is locked" to "볼트가 잠겨 있습니다",
        "That password was rejected" to "비밀번호가 올바르지 않습니다",
        "That item is no longer in the vault" to "해당 항목이 더 이상 볼트에 없습니다",
        "This phone has no vault yet" to "이 휴대폰에는 아직 볼트가 없습니다",
        "This phone already has a vault" to "이 휴대폰에는 이미 볼트가 있습니다",
        "Start again with an invitation" to "초대 코드로 다시 시작하세요",
        "Use at least {min} characters" to "{min}자 이상 입력하세요",
        "The other device did not confirm · nothing was changed" to "다른 기기에서 확인하지 않았습니다 · 아무것도 변경되지 않았습니다",
        "Your other devices did not add this phone in time · cancel on the computer and try again" to "시간 내에 이 휴대폰이 등록되지 않았습니다 · 컴퓨터에서 취소한 뒤 다시 시도하세요",
        "That is not an invitation · copy it again from your computer" to "올바른 초대 코드가 아닙니다 · 컴퓨터에서 다시 복사하세요",
        "This item has no one-time code" to "이 항목에는 일회용 코드가 없습니다",
        "This item no longer has that field · open it again" to "이 항목에 해당 필드가 더 이상 없습니다 · 다시 열어 주세요",
        "Logins are filled only into https pages" to "로그인은 https 페이지에만 입력할 수 있습니다",
        "That login is not saved for this page" to "해당 로그인은 이 페이지용으로 저장되어 있지 않습니다",
        "Only a login can be filled" to "로그인 항목만 입력할 수 있습니다",
        "Only a card can be filled into a card form" to "카드 양식에는 카드 항목만 입력할 수 있습니다",
        "Only an identity can be filled into an identity form" to "신원 정보 양식에는 신원 정보 항목만 입력할 수 있습니다",
        "That login was not chosen for this app · choose it on this screen" to "이 앱용으로 선택된 로그인이 아닙니다 · 이 화면에서 선택하세요",
        "That login is not one this form could be saved into" to "이 양식을 저장할 수 있는 로그인이 아닙니다",
        "Open Secret Manager cannot tell who asks, so it fills nothing" to "요청한 앱을 확인할 수 없어 아무것도 입력하지 않았습니다",
        "The site's request cannot be answered here · {reason}" to "이 사이트의 요청에 응답할 수 없습니다 · {reason}",
        "Your vault already has a passkey for this account on this site" to "이 사이트 계정의 패스키가 이미 볼트에 있습니다",
        "The site asks to verify it is you, which did not happen" to "사이트가 본인 확인을 요청했지만 완료되지 않았습니다",
        "This item changed since you opened it · open it again" to "열어 둔 사이 항목이 변경되었습니다 · 다시 열어 주세요",
        "Two devices changed this item at once · choose a version on your computer" to "두 기기에서 동시에 변경되었습니다 · 컴퓨터에서 버전을 선택하세요",
        "Identities are edited on your computer" to "신원 정보는 컴퓨터에서 편집할 수 있습니다",
        "Choose an export file first" to "먼저 내보내기 파일을 선택하세요",
        "A file of that name is already there" to "같은 이름의 파일이 이미 있습니다",
        "Could not reach your other devices · {reason}" to "다른 기기에 연결할 수 없습니다 · {reason}",
        "This phone's keystore did not answer · try again" to "이 휴대폰의 키 저장소가 응답하지 않았습니다 · 다시 시도하세요",
        "This phone no longer holds its network key · remove it on your computer and join again" to "이 휴대폰의 네트워크 키가 사라졌습니다 · 컴퓨터에서 제거한 뒤 다시 참여하세요",

        // Autofill & Passkey activities
        "Fill a card" to "카드 입력",
        "Nothing to fill" to "입력할 항목 없음",
        "Open Secret Manager cannot tell which app asks, so it fills nothing." to "요청한 앱을 확인할 수 없어 아무것도 입력하지 않았습니다.",
        "Join your vault in Open Secret Manager first." to "먼저 Open Secret Manager에서 볼트에 참여하세요.",
        "This form asks for the card's {fields}. A card is offered to any app or page that asks: choose one only if this is where you mean to pay." to "이 양식은 카드의 {fields}을(를) 요청합니다. 카드는 요청하는 모든 앱이나 페이지에 제안되므로 결제하려는 화면이 맞는지 확인한 뒤 선택하세요.",
        "No card saved" to "저장된 카드 없음",
        "Add a card in Open Secret Manager, or on your computer." to "Open Secret Manager나 컴퓨터에서 카드를 추가하세요.",
        "Fill a one-time code" to "일회용 코드 입력",
        "Fill a login" to "로그인 입력",
        "For {target}" to "대상: {target}",
        "A page in {browser}" to "{browser}의 페이지",
        "For the app {app}" to "앱: {app}",
        "It says it shows {domain}, but it is not a browser Open Secret Manager trusts to say so." to "이 앱이 {domain}을(를) 표시한다고 알렸지만 Open Secret Manager가 신뢰하는 브라우저가 아닙니다.",
        "No login with a one-time code for this site" to "이 사이트용 일회용 코드가 있는 로그인이 없습니다",
        "No login for this site" to "이 사이트에 저장된 로그인이 없습니다",
        "A login is offered only on the site it was saved for: over https, on the same host and port. Browsers on Android do not say which port a page uses, so a login saved for an unusual port is not offered here." to "로그인은 저장된 사이트(https, 동일한 호스트·포트)에서만 제안됩니다. Android 브라우저는 포트 정보를 전달하지 않으므로 비표준 포트로 저장된 로그인은 제안되지 않습니다.",
        "For a site that names {app} as its app" to "{app}을(를) 공식 앱으로 지정한 사이트",
        "Android checked with the site that this app is its own. A login you choose here is offered in this app from now on." to "Android가 이 앱이 해당 사이트의 공식 앱임을 확인했습니다. 여기서 선택한 로그인은 앞으로 이 앱에서도 제안됩니다.",
        "Choose a login for this app…" to "이 앱용 로그인 선택…",
        "Choose another login…" to "다른 로그인 선택…",
        "An app cannot be checked against a login's address. Choose only a login meant for {app}: it is offered to this app again, and to no other." to "앱은 로그인 주소와 자동 대조할 수 없습니다. {app}용 로그인이 맞는지 확인한 뒤 선택하세요. 선택한 로그인은 앞으로 이 앱에만 다시 제안됩니다.",
        "Make a strong password" to "강력한 비밀번호 만들기",
        "Nothing to make" to "생성할 수 없음",
        "Open Secret Manager cannot tell which app asks, so it makes nothing for it." to "요청한 앱을 확인할 수 없어 비밀번호를 생성하지 않았습니다.",
        "This field takes at most {cap} characters" to "이 입력란은 최대 {cap}자까지 허용합니다",
        "Open Secret Manager will not generate a password shorter than {min} characters because it would be too weak to protect this account." to "계정 보호에 너무 취약하므로 Open Secret Manager는 {min}자 미만의 비밀번호를 생성하지 않습니다.",
        "Android shows this screen nothing typed in the form: type the username here to save it with the password." to "Android는 양식에 입력한 값을 이 화면에 전달하지 않습니다. 비밀번호와 함께 저장하려면 여기에 사용자 이름을 입력하세요.",
        "This field takes at most {cap} characters, so the password has {length}." to "이 입력란은 최대 {cap}자까지 허용하므로 비밀번호 길이를 {length}자로 맞췄습니다.",
        "Make another" to "다시 생성",
        "Fill an identity" to "신원 정보 입력",
        "This form asks for {fields}. Only contact and address fields are filled; government ID numbers are never autofilled." to "이 양식은 {fields}을(를) 요청합니다. 연락처와 주소만 입력되며 신분증 번호는 절대 자동 입력되지 않습니다.",
        "No identity saved" to "저장된 신원 정보 없음",
        "Add an identity in Open Secret Manager, or on your computer." to "Open Secret Manager나 컴퓨터에서 신원 정보를 추가하세요.",
        "Save a login" to "로그인 저장",
        "Nothing to save" to "저장할 항목 없음",
        "Submit the form again to save its login." to "로그인을 저장하려면 양식을 다시 제출하세요.",
        "Open Secret Manager cannot tell which app sent this login, so it saves nothing." to "이 로그인을 보낸 앱을 확인할 수 없어 저장하지 않았습니다.",
        "The password the form sent is not shown." to "양식에서 전달된 비밀번호는 표시되지 않습니다.",
        "Already saved, in {title}" to "이미 {title}에 저장되어 있습니다",
        "A new password for a login" to "기존 로그인의 새 비밀번호",
        "Update a login" to "기존 로그인 업데이트",
        "Password updated in {title}" to "{title}의 비밀번호가 업데이트되었습니다",
        "Update the password of {title} ({username})" to "{title} ({username}) 비밀번호 업데이트",
        "Update the password of {title}" to "{title} 비밀번호 업데이트",
        "Save a new login" to "새 로그인 저장",
        "Or save a new login" to "또는 새 로그인 저장",
        "It is offered on {origin} only." to "{origin}에서만 제안됩니다.",
        "It is offered to {app} again, and to no other app." to "앞으로 {app}에서만 제안되며 다른 앱에는 제안되지 않습니다.",
        "Save a passkey" to "패스키 저장",
        "Save a password" to "비밀번호 저장",
        "Sign in with a passkey" to "패스키로 로그인",
        "Sign in with a password" to "비밀번호로 로그인",
        "Unlock Open Secret Manager" to "Open Secret Manager 잠금 해제",
        "Enter this phone's vault password to verify it is you." to "본인 확인을 위해 이 휴대폰의 볼트 비밀번호를 입력하세요.",
        "Use vault password" to "볼트 비밀번호 사용",
        "Vault password" to "볼트 비밀번호",
        "The password is not shown." to "비밀번호는 표시되지 않습니다.",
        "Sign in" to "로그인",
        "to sign in to {rpId} with a passkey" to "패스키로 {rpId}에 로그인하도록",
        "to save a passkey for {rpId}" to "{rpId} 패스키를 저장하도록",
        "{app} is an app, not a browser, and asks {asks}. Go on only if it is that site's own app." to "{app}은(는) 브라우저가 아닌 앱이며 {asks} 요청했습니다. 해당 사이트의 공식 앱이 맞을 때만 계속하세요.",
        "Android verified that {rpId} names this app as its own." to "Android가 {rpId}에서 이 앱을 공식 앱으로 지정했음을 확인했습니다.",
        "Android has not verified that {rpId} names this app as its own." to "Android가 {rpId}에서 이 앱을 공식 앱으로 지정했는지 확인하지 못했습니다.",
        "For {rpId}" to "{rpId}용",
        "A new login for {rpId}" to "{rpId}용 새 로그인",
        "Add to {title}" to "{title}에 추가",
        // Track 1 remote browsers
        "Remote browsers" to "원격 브라우저",
        "Pair a desktop browser over your relay without installing the desktop app" to "데스크톱 앱을 설치하지 않고 릴레이를 통해 PC 브라우저를 페어링합니다",
        "Pair a browser extension on another computer over your relay so it can ask this phone to fill logins, cards, identities, or passkeys. The browser never receives your vault or item list." to "다른 컴퓨터의 브라우저 확장 프로그램을 릴레이로 페어링하면 이 휴대폰에서 로그인, 카드, 신원 정보, 패스키 입력을 승인할 수 있습니다. 브라우저는 보관함이나 항목 목록을 절대 받지 않습니다.",
        "Compare this code in your browser" to "브라우저의 코드와 비교하세요",
        "{label} ({kind}) wants to pair with this phone." to "{label} ({kind})이(가) 이 휴대폰과 페어링을 요청했습니다.",
        "Approve" to "승인",
        "Decline" to "거절",
        "Deny" to "거절",
        "Paste this code in your browser extension's Options" to "이 코드를 브라우저 확장 프로그램의 옵션에 붙여 넣으세요",
        "Waiting for your browser to connect…" to "브라우저 연결을 기다리는 중…",
        "Copy code" to "코드 복사",
        "Relay WebSocket URL" to "릴레이 WebSocket 주소",
        "Name for this phone" to "이 휴대폰 이름",
        "Pair a browser" to "브라우저 페어링",
        "Paired browsers" to "페어링된 브라우저",
        "No remote browsers paired yet." to "페어링된 원격 브라우저가 아직 없습니다.",
        "Remove remote browser?" to "원격 브라우저를 제거할까요?",
        "Remove {label}? It will no longer be able to request fills from this phone." to "{label}을(를) 제거할까요? 이 휴대폰에 더 이상 자동 입력을 요청할 수 없습니다.",
        "Starting browser pairing…" to "브라우저 페어링 시작 중…",
        "Browser pairing code" to "브라우저 페어링 코드",
        "Pairing code copied · cleared in 30 seconds" to "페어링 코드 복사됨 · 30초 후 삭제",
        "Pairing browser…" to "브라우저 페어링 중…",
        "Paired remote browser {label}" to "원격 브라우저 {label} 페어링 완료",
        "Browser pairing declined" to "브라우저 페어링이 거절되었습니다",
        "Remote browser removed" to "원격 브라우저가 제거되었습니다",
        "Filled login on remote browser" to "원격 브라우저에 로그인을 입력했습니다",
        "Saved and filled new login on remote browser" to "새 로그인을 저장하고 원격 브라우저에 입력했습니다",
        "Updated password on remote browser" to "비밀번호를 업데이트하고 원격 브라우저에 입력했습니다",
        "Filled card on remote browser" to "원격 브라우저에 카드를 입력했습니다",
        "Filled identity on remote browser" to "원격 브라우저에 신원 정보를 입력했습니다",
        "Saved passkey on remote browser" to "원격 브라우저용 패스키를 저장했습니다",
        "Signed in on remote browser" to "원격 브라우저에 패스키로 로그인했습니다",
        "Remote request from {browser} for {origin} · unlock to decide" to "{browser}에서 {origin} 입력 요청 도착 · 잠금 해제 후 결정하세요",
        "Remote login request" to "원격 로그인 요청",
        "Remote password request" to "원격 비밀번호 요청",
        "Remote card request" to "원격 카드 요청",
        "Remote identity request" to "원격 신원 정보 요청",
        "Remote passkey creation" to "원격 패스키 생성",
        "Remote passkey sign-in" to "원격 패스키 로그인",
        "From {browser} ({kind})" to "{browser} ({kind})에서 요청",
        "No matching login saved for this exact site." to "이 정확한 사이트 주소에 저장된 로그인이 없습니다.",
        "Fill existing login or update its password:" to "기존 로그인 입력 또는 비밀번호 업데이트:",
        "Update password" to "비밀번호 업데이트",
        "Save & fill strong password" to "강력한 비밀번호 저장 및 입력",
        "No cards saved in your vault." to "보관함에 저장된 카드가 없습니다.",
        "No identities saved in your vault." to "보관함에 저장된 신원 정보가 없습니다.",
        "Site: {rp}" to "사이트: {rp}",
        "This site requires verifying it is you. Enter this phone's vault password to verify." to "이 사이트는 본인 확인을 요구합니다. 계속하려면 이 휴대폰의 볼트 비밀번호를 입력하세요.",
        "Save new passkey" to "새 패스키 저장",
        "No matching passkey for this site." to "이 사이트에 일치하는 패스키가 없습니다.",
        "Use browser's passkey" to "브라우저 자체 패스키 사용",

        // Theme, standalone generator, and UI polish
        "Password generator" to "비밀번호 생성기",
        "Clear search" to "검색어 지우기",
        "Generated password" to "생성된 비밀번호",
        "Generated password copied · cleared in 30 seconds" to "생성된 비밀번호 복사됨 · 30초 후 삭제",
        "Make a strong password or passphrase and copy it" to "강력한 비밀번호나 암호구를 생성하고 복사합니다",
        "Appearance" to "화면 표시",
        "Theme" to "테마",
        "System" to "시스템 설정",
        "Light" to "라이트",
        "Dark" to "다크",
        "Warm Paper in light mode, Warm Obsidian in dark mode" to "라이트 모드는 따뜻한 페이퍼, 다크 모드는 따뜻한 옵시디언 테마를 사용합니다",
        "Passkeys" to "패스키",
        "Every version, and which device made it" to "모든 버전과 변경한 기기 기록",

        // Opt-in 2-of-2 verified updates (ADR-0003)
        "Updates" to "업데이트",
        "Updates · version {version}" to "업데이트 · 버전 {version}",
        "Check periodically for new releases" to "새 릴리스 주기적 확인",
        "Off by default. When turned on, checks GitHub Releases once every 24 hours independently of F-Droid and shows a quiet notice; never downloads or installs APKs automatically." to "기본적으로 꺼져 있습니다. 켜면 F-Droid와 별개로 24시간마다 한 번 GitHub Releases를 확인해 조용히 알려주며, APK를 자동 다운로드하거나 설치하지 않습니다.",
        "Check for updates" to "업데이트 확인",
        "Checking…" to "확인 중…",
        "Up to date ({current})." to "최신 버전입니다 ({current}).",
        "Android {latest} is available{published}" to "Android {latest} 버전이 있습니다{published}",
        "Android {latest} is available" to "Android {latest} 업데이트가 있습니다",
        "Review" to "확인",
        "2-of-2 verified (key {keyId} · Rekor #{logIndex})" to "2-of-2 검증 완료 (키 {keyId} · Rekor #{logIndex})",
        "Expected APK SHA-256: {sha256}" to "예상 APK SHA-256: {sha256}",
        "Pinned signing cert: {cert}" to "고정 서명 인증서: {cert}",
        "Open GitHub release" to "GitHub 릴리스 열기",
        "Open in F-Droid" to "F-Droid에서 열기",
        "Track in Obtainium" to "Obtainium으로 추적",
        "Could not check for updates" to "업데이트를 확인할 수 없습니다",

        // Encrypted file attachments (ADR-0004)
        "{count} file" to "파일 {count}개",
        "{count} files" to "파일 {count}개",
        "Attach file" to "파일 첨부",
        "Attachments" to "첨부 파일",
        "Attaching file…" to "파일 첨부 중…",
        "That file is larger than the 10 MiB limit" to "파일 크기가 10 MiB 제한을 초과합니다",
        "{filename} attached" to "{filename}이(가) 첨부되었습니다",
        "Preparing file…" to "파일 준비 중…",
        "Saving file…" to "파일 저장 중…",
        "Saved unencrypted copy of {filename} · delete it when you are done" to "{filename}의 암호화되지 않은 사본이 저장되었습니다 · 사용 후 삭제하세요",
        "{filename} copied · cleared in 30 seconds" to "{filename} 복사됨 · 30초 후 삭제",
        "Not on this device yet · sync with a device that holds it" to "이 기기에 아직 없습니다 · 파일을 보유한 기기와 동기화하세요",
        "Removed from older history" to "이전 기록에서 정리됨",
        "Copy text" to "텍스트 복사",
        "Save copy" to "사본 저장",
        "Remove attachment?" to "첨부 파일을 제거할까요?",
        "Remove {filename} on all your devices? Local storage is reclaimed after removal." to "모든 기기에서 {filename}을(를) 제거할까요? 제거 후 로컬 저장 공간이 회수됩니다.",
        "Attachment removed" to "첨부 파일이 제거되었습니다",
        "Attached on save" to "저장 시 첨부됨",
        "Up to 10 MiB per file · 16 per item" to "파일당 최대 10 MiB · 항목당 16개",
        "Staging file…" to "파일 준비 중…",
        "Item saved, but {filename} could not be attached" to "항목은 저장되었지만 {filename}을(를) 첨부할 수 없습니다",
    )
}

/** Composable localization helper that recomposes on in-app or system locale changes. */
@Composable
fun tr(english: String, vararg args: Pair<String, Any>): String {
    val systemLocale = LocalConfiguration.current.locales.let { list ->
        if (list.isEmpty) Locale.getDefault() else list[0]
    }
    return I18n.format(english, *args, language = I18n.activeLanguage(systemLocale))
}

/** Non-Composable localization helper for notices, prompts, and services. */
fun trText(english: String, vararg args: Pair<String, Any>): String = I18n.format(english, *args)
