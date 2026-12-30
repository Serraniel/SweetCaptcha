package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	pathpkg "path"
	"strconv"
	"strings"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

// The gate protects whole hosts. A reverse proxy asks GET /gate/auth before
// each request. Visitors without a valid pass are sent to an interstitial page
// served under gatePrefix on the protected host itself, so that the pass cookie
// it sets belongs to that host. See docs/OPERATIONS.md for proxy configuration.
const (
	gatePrefix = "/.sweetcaptcha"
	gateAction = "gate"
	// The __Host- prefix makes browsers refuse the cookie unless it is Secure,
	// host-only and scoped to "/". Plain-HTTP deployments get the unprefixed name.
	passCookieSecure = "__Host-sc-pass" //nolint:gosec // A cookie name, not a credential.
	passCookiePlain  = "sc-pass"
	headerGate       = "X-SweetCaptcha-Gate"
)

//go:embed gate.html
var gatePageSource string

var gatePage = template.Must(template.New("gate").Parse(gatePageSource))

// gateJS submits the form once the widget has a token. It is served from the
// protected host, so the page's CSP can stay free of inline script.
const gateJS = `window.scGatePass=function(){var f=document.getElementById("gate");if(f)f.submit()};`

type passClaims struct {
	Gate string `json:"g"`
	Host string `json:"h"`
	Exp  int64  `json:"x"`
	Net  string `json:"n,omitempty"`
	UA   string `json:"u"`
	// Issued is when the pass was issued, for passes_valid_from.
	Issued int64 `json:"i,omitempty"`
}

//nolint:misspell // Translations, which an English spell checker misreads.
var gateText = map[string]struct{ title, intro, noscript, cont, failed, rate, resend, cookies, language, apply string }{
	"en": {
		title:    "One moment, please",
		intro:    "This site checks that visitors are people before it shows its pages. This usually takes a few seconds and happens once per visit.",
		noscript: "This check needs JavaScript. Please allow it for this site and reload the page.",
		cont:     "Continue",
		failed:   "The check did not succeed. Please try again.",
		rate:     "You are asked again because this browser made many requests in a short time. This can happen with fast browsing, many open tabs or tools that load pages in advance.",
		resend:   "Your form was not sent, because the check for this site expired. After the check, please send it again.",
		cookies:  "The check passed, but this browser did not keep its pass. Allow cookies for this site and try again.",
		language: "Language",
		apply:    "Apply",
	},
	"de": {
		title:    "Einen Moment, bitte",
		intro:    "Diese Seite prüft, ob Besucher Menschen sind, bevor sie ihre Inhalte zeigt. Das dauert meist wenige Sekunden und geschieht einmal pro Besuch.",
		noscript: "Diese Prüfung braucht JavaScript. Bitte erlaube es für diese Seite und lade sie neu.",
		cont:     "Weiter",
		failed:   "Die Prüfung war nicht erfolgreich. Bitte versuche es erneut.",
		rate:     "Du wirst erneut gefragt, weil dieser Browser in kurzer Zeit viele Anfragen gestellt hat. Das kann bei schnellem Surfen, vielen offenen Tabs oder Werkzeugen passieren, die Seiten im Voraus laden.",
		resend:   "Dein Formular wurde nicht gesendet, weil die Prüfung für diese Seite abgelaufen ist. Bitte sende es nach der Prüfung erneut.",
		cookies:  "Die Überprüfung war erfolgreich, aber dieser Browser hat den Nachweis nicht gespeichert. Erlaube Cookies für diese Seite und versuche es erneut.",
		language: "Sprache",
		apply:    "Übernehmen",
	},
	"fr": {
		title:    "Un instant, s'il vous plaît",
		intro:    "Ce site vérifie que ses visiteurs sont des personnes avant d'afficher ses pages. Cela prend généralement quelques secondes et n'a lieu qu'une fois par visite.",
		noscript: "Cette vérification nécessite JavaScript. Autorisez-le pour ce site et rechargez la page.",
		cont:     "Continuer",
		failed:   "La vérification n'a pas abouti. Veuillez réessayer.",
		rate:     "Une nouvelle vérification est demandée, car ce navigateur a envoyé de nombreuses requêtes en peu de temps. Cela peut arriver en naviguant rapidement, avec de nombreux onglets ouverts ou avec des outils qui chargent les pages à l'avance.",
		resend:   "Votre formulaire n’a pas été envoyé, car la vérification de ce site a expiré. Après la vérification, veuillez l’envoyer à nouveau.",
		cookies:  "La vérification a réussi, mais ce navigateur n'a pas conservé son accès. Autorisez les cookies pour ce site et réessayez.",
		language: "Langue",
		apply:    "Appliquer",
	},
	"es": {
		title:    "Un momento, por favor",
		intro:    "Este sitio comprueba que sus visitantes son personas antes de mostrar sus páginas. Suele tardar unos segundos y ocurre una vez por visita.",
		noscript: "Esta comprobación necesita JavaScript. Permítelo para este sitio y recarga la página.",
		cont:     "Continuar",
		failed:   "La comprobación no se ha completado. Vuelve a intentarlo.",
		rate:     "Se te pide de nuevo porque este navegador ha hecho muchas solicitudes en poco tiempo. Puede ocurrir al navegar rápido, con muchas pestañas abiertas o con herramientas que cargan páginas por adelantado.",
		resend:   "Tu formulario no se envió porque la comprobación de este sitio caducó. Después de la comprobación, vuelve a enviarlo.",
		cookies:  "La comprobación se ha superado, pero este navegador no ha guardado el acceso. Permite las cookies para este sitio y vuelve a intentarlo.",
		language: "Idioma",
		apply:    "Aplicar",
	},
	"pt": {
		title:    "Um momento, por favor",
		intro:    "Este site verifica se os visitantes são pessoas antes de mostrar suas páginas. Isso costuma levar alguns segundos e acontece uma vez por visita.",
		noscript: "Esta verificação precisa de JavaScript. Permita-o para este site e recarregue a página.",
		cont:     "Continuar",
		failed:   "A verificação não foi concluída. Tente novamente.",
		rate:     "A verificação é pedida novamente porque este navegador fez muitos pedidos em pouco tempo. Isso pode acontecer ao navegar rapidamente, com muitos separadores abertos ou com ferramentas que carregam páginas antecipadamente.",
		resend:   "O seu formulário não foi enviado porque a verificação deste site expirou. Depois da verificação, envie-o novamente.",
		cookies:  "A verificação foi concluída, mas este navegador não guardou o acesso. Permita cookies para este site e tente novamente.",
		language: "Idioma",
		apply:    "Aplicar",
	},
	"it": {
		title:    "Un momento, per favore",
		intro:    "Questo sito verifica che i visitatori siano persone prima di mostrare le sue pagine. Di solito richiede pochi secondi e avviene una volta per visita.",
		noscript: "Questa verifica richiede JavaScript. Consentilo per questo sito e ricarica la pagina.",
		cont:     "Continua",
		failed:   "La verifica non è riuscita. Riprova.",
		rate:     "La verifica viene richiesta di nuovo perché questo browser ha inviato molte richieste in poco tempo. Può succedere navigando velocemente, con molte schede aperte o con strumenti che caricano le pagine in anticipo.",
		resend:   "Il modulo non è stato inviato perché la verifica per questo sito è scaduta. Dopo la verifica, invialo di nuovo.",
		cookies:  "La verifica è riuscita, ma questo browser non ha conservato l'accesso. Consenti i cookie per questo sito e riprova.",
		language: "Lingua",
		apply:    "Applica",
	},
	"nl": {
		title:    "Een ogenblik geduld",
		intro:    "Deze site controleert of bezoekers mensen zijn voordat de pagina's worden getoond. Dat duurt meestal een paar seconden en gebeurt één keer per bezoek.",
		noscript: "Deze controle heeft JavaScript nodig. Sta het toe voor deze site en laad de pagina opnieuw.",
		cont:     "Doorgaan",
		failed:   "De controle is niet gelukt. Probeer het opnieuw.",
		rate:     "Je wordt opnieuw gecontroleerd omdat deze browser in korte tijd veel verzoeken heeft gedaan. Dat kan gebeuren bij snel surfen, veel open tabbladen of hulpmiddelen die pagina's vooraf laden.",
		resend:   "Je formulier is niet verzonden, omdat de controle voor deze site is verlopen. Verzend het na de controle opnieuw.",
		cookies:  "De controle is gelukt, maar deze browser heeft de toegang niet bewaard. Sta cookies toe voor deze site en probeer het opnieuw.",
		language: "Taal",
		apply:    "Toepassen",
	},
	"pl": {
		title:    "Chwileczkę",
		intro:    "Ta strona sprawdza, czy odwiedzający są ludźmi, zanim pokaże swoje treści. Zwykle trwa to kilka sekund i odbywa się raz na wizytę.",
		noscript: "To sprawdzenie wymaga JavaScriptu. Zezwól na niego dla tej strony i odśwież ją.",
		cont:     "Dalej",
		failed:   "Sprawdzenie się nie powiodło. Spróbuj ponownie.",
		rate:     "Weryfikacja jest wymagana ponownie, ponieważ ta przeglądarka wysłała wiele żądań w krótkim czasie. Może się to zdarzyć przy szybkim przeglądaniu, wielu otwartych kartach lub narzędziach, które wczytują strony z wyprzedzeniem.",
		resend:   "Formularz nie został wysłany, ponieważ weryfikacja dla tej strony wygasła. Po weryfikacji wyślij go ponownie.",
		cookies:  "Weryfikacja się powiodła, ale ta przeglądarka nie zachowała dostępu. Zezwól na pliki cookie dla tej witryny i spróbuj ponownie.",
		language: "Język",
		apply:    "Zastosuj",
	},
	"cs": {
		title:    "Chvíli strpení",
		intro:    "Tento web před zobrazením stránek ověřuje, že návštěvníci jsou lidé. Obvykle to trvá několik sekund a proběhne jednou za návštěvu.",
		noscript: "Toto ověření vyžaduje JavaScript. Povolte ho pro tento web a načtěte stránku znovu.",
		cont:     "Pokračovat",
		failed:   "Ověření se nezdařilo. Zkuste to prosím znovu.",
		rate:     "Ověření je vyžadováno znovu, protože tento prohlížeč odeslal v krátké době mnoho požadavků. To se může stát při rychlém procházení, s mnoha otevřenými kartami nebo s nástroji, které načítají stránky předem.",
		resend:   "Formulář nebyl odeslán, protože ověření pro tento web vypršelo. Po ověření jej prosím odešlete znovu.",
		cookies:  "Ověření proběhlo úspěšně, ale tento prohlížeč si přístup neuložil. Povolte pro tento web soubory cookie a zkuste to znovu.",
		language: "Jazyk",
		apply:    "Použít",
	},
	"sv": {
		title:    "Ett ögonblick",
		intro:    "Den här webbplatsen kontrollerar att besökare är människor innan den visar sina sidor. Det tar oftast några sekunder och sker en gång per besök.",
		noscript: "Kontrollen behöver JavaScript. Tillåt det för den här webbplatsen och ladda om sidan.",
		cont:     "Fortsätt",
		failed:   "Kontrollen lyckades inte. Försök igen.",
		rate:     "Du kontrolleras igen eftersom den här webbläsaren gjorde många förfrågningar på kort tid. Det kan hända vid snabb surfning, många öppna flikar eller verktyg som laddar sidor i förväg.",
		resend:   "Formuläret skickades inte, eftersom kontrollen för den här webbplatsen har gått ut. Skicka det igen efter kontrollen.",
		cookies:  "Kontrollen lyckades, men webbläsaren sparade inte åtkomsten. Tillåt cookies för den här webbplatsen och försök igen.",
		language: "Språk",
		apply:    "Använd",
	},
	"ru": {
		title:    "Минутку, пожалуйста",
		intro:    "Прежде чем показать страницы, этот сайт проверяет, что посетители — люди. Обычно это занимает несколько секунд и происходит один раз за посещение.",
		noscript: "Для проверки нужен JavaScript. Разрешите его для этого сайта и обновите страницу.",
		cont:     "Продолжить",
		failed:   "Проверка не пройдена. Попробуйте ещё раз.",
		rate:     "Проверка запрошена повторно, потому что этот браузер отправил много запросов за короткое время. Так бывает при быстром просмотре, большом числе открытых вкладок или при использовании инструментов, которые загружают страницы заранее.",
		resend:   "Форма не отправлена, потому что проверка для этого сайта истекла. После проверки отправьте её ещё раз.",
		cookies:  "Проверка пройдена, но этот браузер не сохранил доступ. Разрешите файлы cookie для этого сайта и повторите попытку.",
		language: "Язык",
		apply:    "Применить",
	},
	"uk": {
		title:    "Хвилинку, будь ласка",
		intro:    "Перш ніж показати сторінки, цей сайт перевіряє, що відвідувачі — люди. Зазвичай це триває кілька секунд і відбувається один раз за відвідування.",
		noscript: "Для перевірки потрібен JavaScript. Дозвольте його для цього сайту й оновіть сторінку.",
		cont:     "Продовжити",
		failed:   "Перевірку не пройдено. Спробуйте ще раз.",
		rate:     "Перевірку запитано повторно, бо цей браузер надіслав багато запитів за короткий час. Так буває під час швидкого перегляду, з багатьма відкритими вкладками або з інструментами, що завантажують сторінки заздалегідь.",
		resend:   "Форму не надіслано, бо перевірка для цього сайту завершилася. Після перевірки надішліть її ще раз.",
		cookies:  "Перевірку пройдено, але цей браузер не зберіг доступ. Дозвольте файли cookie для цього сайту та спробуйте ще раз.",
		language: "Мова",
		apply:    "Застосувати",
	},
	"tr": {
		title:    "Lütfen bir dakika",
		intro:    "Bu site, sayfalarını göstermeden önce ziyaretçilerin insan olduğunu doğrular. Bu genellikle birkaç saniye sürer ve her ziyarette bir kez yapılır.",
		noscript: "Bu kontrol için JavaScript gerekir. Bu site için izin verin ve sayfayı yenileyin.",
		cont:     "Devam",
		failed:   "Kontrol başarılı olmadı. Lütfen tekrar deneyin.",
		rate:     "Bu tarayıcı kısa sürede çok sayıda istek gönderdiği için yeniden doğrulama isteniyor. Bu, hızlı gezinirken, çok sayıda sekme açıkken veya sayfaları önceden yükleyen araçlar kullanılırken olabilir.",
		resend:   "Formunuz gönderilmedi, çünkü bu sitenin doğrulamasının süresi doldu. Doğrulamadan sonra lütfen yeniden gönderin.",
		cookies:  "Doğrulama başarılı oldu, ancak bu tarayıcı erişimi saklamadı. Bu site için çerezlere izin verin ve yeniden deneyin.",
		language: "Dil",
		apply:    "Uygula",
	},
	"ar": {
		title:    "لحظة من فضلك",
		intro:    "يتحقق هذا الموقع من أن زواره بشر قبل أن يعرض صفحاته. يستغرق ذلك عادةً بضع ثوانٍ ويحدث مرة واحدة في كل زيارة.",
		noscript: "يحتاج هذا التحقق إلى JavaScript. اسمح به لهذا الموقع ثم أعد تحميل الصفحة.",
		cont:     "متابعة",
		failed:   "لم ينجح التحقق. يُرجى المحاولة مرة أخرى.",
		rate:     "يُطلب منك التحقق مرة أخرى لأن هذا المتصفح أرسل طلبات كثيرة في وقت قصير. قد يحدث ذلك عند التصفح السريع أو مع فتح علامات تبويب كثيرة أو مع أدوات تحمّل الصفحات مسبقًا.",
		resend:   "لم يُرسل النموذج لأن صلاحية التحقق لهذا الموقع انتهت. بعد التحقق، يُرجى إرساله مرة أخرى.",
		cookies:  "نجح التحقق، لكن هذا المتصفح لم يحتفظ بالإذن. اسمح بملفات تعريف الارتباط لهذا الموقع ثم حاول مرة أخرى.",
		language: "اللغة",
		apply:    "تطبيق",
	},
	"hi": {
		title:    "कृपया एक क्षण रुकें",
		intro:    "यह साइट अपने पेज दिखाने से पहले जाँचती है कि आगंतुक इंसान हैं। इसमें आमतौर पर कुछ सेकंड लगते हैं और यह हर विज़िट में एक बार होता है।",
		noscript: "इस जाँच के लिए JavaScript चाहिए। कृपया इस साइट के लिए इसकी अनुमति दें और पेज फिर से लोड करें।",
		cont:     "जारी रखें",
		failed:   "जाँच सफल नहीं हुई। कृपया फिर से कोशिश करें।",
		rate:     "आपसे दोबारा पूछा जा रहा है क्योंकि इस ब्राउज़र ने कम समय में बहुत सारे अनुरोध भेजे। ऐसा तेज़ ब्राउज़िंग, कई खुले टैब या पेज पहले से लोड करने वाले टूल के कारण हो सकता है।",
		resend:   "आपका फ़ॉर्म नहीं भेजा गया, क्योंकि इस साइट की जाँच की अवधि समाप्त हो गई। जाँच के बाद कृपया इसे फिर से भेजें।",
		cookies:  "जाँच सफल रही, लेकिन इस ब्राउज़र ने पहुँच सहेजी नहीं। इस साइट के लिए कुकीज़ की अनुमति दें और फिर से प्रयास करें।",
		language: "भाषा",
		apply:    "लागू करें",
	},
	"id": {
		title:    "Mohon tunggu sebentar",
		intro:    "Situs ini memeriksa bahwa pengunjungnya manusia sebelum menampilkan halamannya. Biasanya hanya beberapa detik dan dilakukan sekali per kunjungan.",
		noscript: "Pemeriksaan ini memerlukan JavaScript. Izinkan untuk situs ini lalu muat ulang halaman.",
		cont:     "Lanjutkan",
		failed:   "Pemeriksaan tidak berhasil. Silakan coba lagi.",
		rate:     "Anda diminta lagi karena browser ini membuat banyak permintaan dalam waktu singkat. Ini bisa terjadi saat menjelajah dengan cepat, membuka banyak tab, atau memakai alat yang memuat halaman lebih dulu.",
		resend:   "Formulir Anda tidak terkirim karena pemeriksaan untuk situs ini kedaluwarsa. Setelah pemeriksaan, kirim lagi.",
		cookies:  "Pemeriksaan berhasil, tetapi browser ini tidak menyimpan aksesnya. Izinkan cookie untuk situs ini, lalu coba lagi.",
		language: "Bahasa",
		apply:    "Terapkan",
	},
	"vi": {
		title:    "Vui lòng chờ một chút",
		intro:    "Trang này kiểm tra để chắc chắn khách truy cập là người trước khi hiển thị nội dung. Việc này thường mất vài giây và chỉ diễn ra một lần mỗi lượt truy cập.",
		noscript: "Bước kiểm tra này cần JavaScript. Hãy cho phép JavaScript cho trang này rồi tải lại trang.",
		cont:     "Tiếp tục",
		failed:   "Kiểm tra không thành công. Vui lòng thử lại.",
		rate:     "Bạn được yêu cầu kiểm tra lại vì trình duyệt này đã gửi nhiều yêu cầu trong thời gian ngắn. Điều này có thể xảy ra khi duyệt web nhanh, mở nhiều thẻ hoặc dùng công cụ tải trước trang.",
		resend:   "Biểu mẫu của bạn chưa được gửi vì lượt kiểm tra cho trang này đã hết hạn. Sau khi kiểm tra, vui lòng gửi lại.",
		cookies:  "Bước kiểm tra đã thành công, nhưng trình duyệt này không lưu quyền truy cập. Hãy cho phép cookie cho trang web này rồi thử lại.",
		language: "Ngôn ngữ",
		apply:    "Áp dụng",
	},
	"zh": {
		title:    "请稍候",
		intro:    "本站在显示页面之前会确认访问者是真人。这通常只需几秒钟，每次访问只进行一次。",
		noscript: "此检查需要 JavaScript。请允许本站运行 JavaScript 并刷新页面。",
		cont:     "继续",
		failed:   "检查未通过，请重试。",
		rate:     "由于此浏览器在短时间内发出了大量请求，因此需要再次验证。快速浏览、打开许多标签页或使用预先加载网页的工具时可能会出现这种情况。",
		resend:   "您的表单未发送，因为本网站的验证已过期。验证后请重新发送。",
		cookies:  "检查已通过，但此浏览器没有保存访问凭证。请允许本站使用 Cookie，然后重试。",
		language: "语言",
		apply:    "应用",
	},
	"zh-TW": {
		title:    "請稍候",
		intro:    "本站在顯示頁面之前會確認訪客是真人。這通常只需要幾秒鐘，每次造訪只會進行一次。",
		noscript: "此檢查需要 JavaScript。請允許本站執行 JavaScript 並重新載入頁面。",
		cont:     "繼續",
		failed:   "檢查未通過，請再試一次。",
		rate:     "由於此瀏覽器在短時間內發出了大量請求，因此需要再次驗證。快速瀏覽、開啟許多分頁或使用預先載入網頁的工具時可能會發生這種情況。",
		resend:   "您的表單未送出，因為本網站的驗證已過期。驗證後請重新送出。",
		cookies:  "檢查已通過，但此瀏覽器沒有保存存取憑證。請允許本站使用 Cookie，然後再試一次。",
		language: "語言",
		apply:    "套用",
	},
	"ja": {
		title:    "少々お待ちください",
		intro:    "このサイトでは、ページを表示する前に訪問者が人間であることを確認しています。通常は数秒で終わり、訪問ごとに一度だけ行われます。",
		noscript: "この確認には JavaScript が必要です。このサイトで JavaScript を許可し、ページを再読み込みしてください。",
		cont:     "続ける",
		failed:   "確認できませんでした。もう一度お試しください。",
		rate:     "このブラウザが短時間に多くのリクエストを送信したため、もう一度確認しています。すばやい閲覧、多数のタブ、ページを事前に読み込むツールなどで起こることがあります。",
		resend:   "このサイトの確認の有効期限が切れたため、フォームは送信されませんでした。確認後にもう一度送信してください。",
		cookies:  "確認は完了しましたが、このブラウザーはアクセス情報を保存しませんでした。このサイトの Cookie を許可して、もう一度お試しください。",
		language: "言語",
		apply:    "適用",
	},
	"ko": {
		title:    "잠시만 기다려 주세요",
		intro:    "이 사이트는 페이지를 보여 주기 전에 방문자가 사람인지 확인합니다. 보통 몇 초면 끝나며 방문할 때마다 한 번만 진행됩니다.",
		noscript: "이 확인에는 JavaScript가 필요합니다. 이 사이트에서 JavaScript를 허용한 뒤 페이지를 새로 고치세요.",
		cont:     "계속",
		failed:   "확인에 실패했습니다. 다시 시도해 주세요.",
		rate:     "이 브라우저가 짧은 시간에 많은 요청을 보내서 다시 확인하고 있습니다. 빠르게 탐색하거나 탭을 많이 열어 두거나 페이지를 미리 불러오는 도구를 사용할 때 생길 수 있습니다.",
		resend:   "이 사이트의 확인이 만료되어 양식이 전송되지 않았습니다. 확인 후 다시 보내 주세요.",
		cookies:  "확인은 통과했지만 이 브라우저가 접근 정보를 저장하지 않았습니다. 이 사이트의 쿠키를 허용한 후 다시 시도해 주세요.",
		language: "언어",
		apply:    "적용",
	},
}

func (s *Server) gateRoutes(mux *http.ServeMux) {
	if len(s.cfg.Gates) == 0 {
		return
	}
	mux.HandleFunc("GET /gate/auth", s.handleGateAuth)
	mux.HandleFunc("HEAD /gate/auth", s.handleGateAuth)
	mux.HandleFunc("GET "+gatePrefix+"/gate", s.handleGatePage)
	mux.HandleFunc("POST "+gatePrefix+"/pass", s.handleGatePass)
	mux.HandleFunc("GET "+gatePrefix+"/gate.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte(gateJS))
	})
}

// fromProxy reports whether forwarding headers on r may be believed.
func (s *Server) fromProxy(r *http.Request) bool {
	return s.trusted(peerAddr(r))
}

// gateHost returns the protected host the request is about, lower-cased and
// without a port.
func (s *Server) gateHost(r *http.Request) string {
	host, ok := s.forwardedHost(r)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(stripHostPort(host), "."))
}

// forwardedHost returns the host the visitor asked for, as the trusted proxy
// reports it. Entries that disagree, in one line or across repeated lines,
// make it ambiguous: a client may have sent its own value that the proxy
// extended rather than replaced. Then ok is false and no gate applies.
func (s *Server) forwardedHost(r *http.Request) (host string, ok bool) {
	if !s.fromProxy(r) {
		return r.Host, true
	}
	var seen string
	for _, line := range r.Header.Values("X-Forwarded-Host") {
		for _, v := range strings.Split(line, ",") {
			v = strings.ToLower(strings.TrimSpace(v))
			switch {
			case v == "":
			case seen == "":
				seen = v
			case v != seen:
				return "", false
			}
		}
	}
	if seen == "" {
		return r.Host, true
	}
	return seen, true
}

// singleHeader returns a header's value when every line of it agrees. URIs may
// contain commas, so lines are compared whole.
func singleHeader(r *http.Request, name string) (string, bool) {
	vals := r.Header.Values(name)
	for _, v := range vals[min(1, len(vals)):] {
		if v != vals[0] {
			return "", false
		}
	}
	if len(vals) == 0 {
		return "", true
	}
	return vals[0], true
}

func stripHostPort(host string) string {
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i > 0 {
			return host[1:i]
		}
	}
	if i := strings.LastIndexByte(host, ':'); i > 0 && strings.Count(host, ":") == 1 {
		return host[:i]
	}
	return host
}

// proxyIncomplete reports a request from the proxy that lacks a header every
// documented proxy configuration sends. The gate still decides safely without
// them, but they are needed for path rules, network rules and the Secure pass.
func proxyIncomplete(r *http.Request) bool {
	h := r.Header
	return h.Get("X-Forwarded-Uri") == "" && h.Get("X-Original-URI") == "" || h.Get("X-Forwarded-For") == "" || h.Get("X-Forwarded-Proto") == ""
}

// gateURI returns the original request target as reported by the proxy.
// Both common header names are read. If a request carries both and they
// disagree, one of them came from somewhere other than the proxy, so the target
// is treated as unknown and no path rule applies. A proxy that sends neither
// is misconfigured, and the target is unknown too: taking it as "/" would
// let deny paths never match.
func (s *Server) gateURI(r *http.Request) string {
	if !s.fromProxy(r) {
		return "/"
	}
	a, okA := singleHeader(r, "X-Forwarded-Uri")
	b, okB := singleHeader(r, "X-Original-URI")
	switch {
	case !okA || !okB:
		return ""
	case a != "" && b != "" && a != b:
		return ""
	case a != "":
		return a
	case b != "":
		return b
	}
	return ""
}

func (s *Server) gateMethod(r *http.Request) string {
	if s.fromProxy(r) {
		for _, h := range []string{"X-Forwarded-Method", "X-Original-Method"} {
			v, ok := singleHeader(r, h)
			if !ok {
				// Conflicting methods: treat it as a request that cannot be
				// redirected, which gets a 401.
				return "CONFLICT"
			}
			if v != "" {
				return strings.ToUpper(v)
			}
		}
	}
	return http.MethodGet
}

// gateSecure reports whether the visitor reached the protected host over HTTPS.
func (s *Server) gateSecure(r *http.Request) bool {
	if s.fromProxy(r) {
		if lines := r.Header.Values("X-Forwarded-Proto"); len(lines) > 0 {
			// Any https entry means the Secure cookie. A client that adds one
			// can only make its own pass harder to keep.
			for _, v := range strings.Split(strings.Join(lines, ","), ",") {
				if strings.EqualFold(strings.TrimSpace(v), "https") {
					return true
				}
			}
			return false
		}
	}
	return r.TLS != nil
}

func (s *Server) gateFor(host string) *config.Gate {
	for i := range s.cfg.Gates {
		if s.cfg.Gates[i].HostCovered(host) {
			return &s.cfg.Gates[i]
		}
	}
	return nil
}

func (s *Server) uaTag(ua string) string {
	m := hmac.New(sha256.New, s.ring.Derive("gate-ua", ""))
	m.Write([]byte(ua))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:9])
}

// validPass checks the visitor's pass cookie without touching the store, so the
// auth endpoint stays cheap on every request; only pass_per_minute adds a
// counter. It returns an identifier of the pass for that counter.
func (s *Server) validPass(r *http.Request, g *config.Gate, host string) (id string, ok bool) {
	for _, name := range []string{passCookieSecure, passCookiePlain} {
		c, err := r.Cookie(name)
		if err != nil || len(c.Value) > maxTokenLen {
			continue
		}
		var p passClaims
		if s.passBox.Open(c.Value, &p) != nil {
			continue
		}
		if p.Gate != g.Name || p.Host != host || s.now().Unix() > p.Exp {
			continue
		}
		if !g.PassesValidFrom.IsZero() && p.Issued < g.PassesValidFrom.Unix() {
			continue
		}
		if p.UA != s.uaTag(r.UserAgent()) {
			continue
		}
		if p.Net != "" && p.Net != s.networkPseudonym(s.clientAddr(r)) {
			continue
		}
		// Every pass is sealed with a fresh nonce, so its value identifies it.
		sum := sha256.Sum256([]byte(c.Value))
		return base64.RawURLEncoding.EncodeToString(sum[:12]), true
	}
	return "", false
}

// passOverRateNow reports, without counting, whether the visitor's pass is
// valid but over pass_per_minute, so the check page can say why it is shown
// again. It works with any proxy, since the page reads the cookie itself.
func (s *Server) passOverRateNow(r *http.Request, g *config.Gate) bool {
	if g.PassPerMinute <= 0 {
		return false
	}
	id, ok := s.validPass(r, g, s.gateHost(r))
	if !ok {
		return false
	}
	v, found, err := s.store.Get(r.Context(), "gpr:"+g.Name+":"+id)
	if err != nil || !found {
		return false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n > int64(g.PassPerMinute)
}

// passOverRate counts a request against its pass and reports whether the pass
// went over the gate's pass_per_minute. A store error does not block anyone.
func (s *Server) passOverRate(r *http.Request, g *config.Gate, id string) bool {
	if g.PassPerMinute <= 0 {
		return false
	}
	n, err := s.store.Incr(r.Context(), "gpr:"+g.Name+":"+id, 1, time.Minute)
	return err == nil && n > int64(g.PassPerMinute)
}

// navigational reports whether the original request was a page load that can be
// redirected to the interstitial. Script requests and form posts get a 401, which
// clients can handle, instead of a redirect to an HTML page.
func (s *Server) navigational(r *http.Request) bool {
	if m := s.gateMethod(r); m != http.MethodGet && m != http.MethodHead {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	accept := r.Header.Get("Accept")
	return accept == "" || strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
}

// formNavigation reports whether the request is a browser sending a form as a
// page load, as opposed to a script's request or a page load by GET.
func (s *Server) formNavigation(r *http.Request) bool {
	if m := s.gateMethod(r); m != http.MethodPost {
		return false
	}
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// formReturn is where the check page returns to after a form was refused: the
// page the form was on, if the browser named one on the same host. host is the
// gate host, without a port.
func formReturn(r *http.Request, host string) string {
	if u, err := url.Parse(r.Header.Get("Referer")); err == nil && u.Host != "" && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), host) {
		return safeReturn(u.RequestURI())
	}
	return "/"
}

func (s *Server) handleGateAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		// A host the proxy sends here but no gate covers is a misconfiguration.
		// Fail closed, and say why in a header the operator can log.
		w.Header().Set(headerGate, "deny; reason=no-gate")
		http.Error(w, "no gate covers this host", http.StatusForbidden)
		return
	}
	if s.fromProxy(r) && proxyIncomplete(r) {
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.GateProxyIncomplete)
	}
	uri := s.gateURI(r)
	path, canonical := canonicalPath(uri)
	if canonical && gatePages[path] {
		w.Header().Set(headerGate, "allow; reason=gate-page")
		w.WriteHeader(http.StatusOK)
		return
	}
	verdict, reason := s.gatePolicy(r, g, path, canonical)
	if verdict {
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.GateAllow)
		if name, ok := strings.CutPrefix(reason, "agent="); ok {
			s.stats.Add(r.Context(), g.SiteRef.Name, stats.AgentCounter(name))
		}
		w.Header().Set(headerGate, "allow; reason="+reason)
		w.WriteHeader(http.StatusOK)
		return
	}
	// A known agent over its rate limit is refused outright: it identified
	// itself, so a challenge it cannot solve would only waste its requests.
	if name, ok := strings.CutPrefix(reason, "agent-limit="); ok {
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.AgentLimited)
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.AgentLimitedCounter(name))
		if g.ReportOnly {
			s.reportOnly(w, r, g, stats.GateWouldDeny, "deny; reason="+reason)
			return
		}
		w.Header().Set(headerGate, "deny; reason="+reason)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit for this agent reached", http.StatusForbidden)
		return
	}
	challenge := "challenge"
	if id, ok := s.validPass(r, g, host); ok {
		if !s.passOverRate(r, g, id) {
			w.Header().Set(headerGate, "allow; reason=pass")
			w.WriteHeader(http.StatusOK)
			return
		}
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.GatePassLimited)
		challenge = "challenge; reason=pass-rate"
	}
	if g.ReportOnly {
		s.reportOnly(w, r, g, stats.GateWouldChallenge, challenge)
		return
	}
	s.stats.Add(r.Context(), g.SiteRef.Name, stats.GateChallenge)
	w.Header().Set(headerGate, challenge)
	// A person who sends a form after their pass expired gets the check page in
	// place of a bare 401. It says the form was not sent, and returns to the
	// page the form was on.
	if r.URL.Query().Get("status") != "401" && s.formNavigation(r) {
		s.renderGate(w, r, g, formReturn(r, host), gateNoteResend, http.StatusUnauthorized)
		return
	}
	if r.URL.Query().Get("status") == "401" || !s.navigational(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("verification required: load " + gatePrefix + "/gate in a browser\n"))
		return
	}
	w.Header().Set("Location", s.gateLocation(r, host, uri))
	w.WriteHeader(http.StatusFound)
}

// gateLocation is where the challenge redirect sends a visitor. It is
// relative, unless the proxy asks for ?redirect=absolute because it resolves
// a relative Location against the auth server's own address (Traefik does).
// The absolute form uses the gate's matched host, never the forwarded value
// itself, and keeps a port only when it is a valid number.
func (s *Server) gateLocation(r *http.Request, host, uri string) string {
	loc := gatePrefix + "/gate?" + url.Values{"r": {uri}}.Encode()
	if r.URL.Query().Get("redirect") != "absolute" {
		return loc
	}
	scheme := "http"
	if s.gateSecure(r) {
		scheme = "https"
	}
	if raw, ok := s.forwardedHost(r); ok {
		if _, port, err := net.SplitHostPort(raw); err == nil {
			if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 && strconv.Itoa(n) == port {
				return scheme + "://" + net.JoinHostPort(host, port) + loc
			}
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + loc
}

// reportOnly lets a request through that a report_only gate would have
// challenged or refused, counts it, and names the decision in the header.
func (s *Server) reportOnly(w http.ResponseWriter, r *http.Request, g *config.Gate, counter, would string) {
	s.stats.Add(r.Context(), g.SiteRef.Name, counter)
	w.Header().Set(headerGate, "allow; reason=report-only; would="+would)
	w.WriteHeader(http.StatusOK)
}

// gatePolicy applies the gate's allow and deny rules. A deny path only removes
// the path allowance: a request on it still needs a pass or a machine token, so
// that operators can protect login pages without locking out their own tools.
func (s *Server) gatePolicy(r *http.Request, g *config.Gate, path string, canonical bool) (bool, string) {
	// A machine token is an explicit credential, so it passes everywhere.
	if name := s.gateToken(r, g); name != "" {
		return true, "token=" + name
	}
	// A target that is not canonical may be served from another path than the
	// one it appears to name (dot segments, encoded separators, duplicate
	// slashes), so no path rule can be trusted for it, and with deny paths
	// configured it might reach one of them.
	if !canonical {
		if len(g.Deny.Paths) > 0 {
			return false, ""
		}
	} else if config.PathMatch(g.Deny.Paths, path) {
		return false, ""
	}
	if name, limited := s.signedAgent(r, "gate:"+g.Name, g.Allow.SignedAgents); limited {
		return false, "agent-limit=" + name
	} else if name != "" {
		return true, "agent=" + name
	}
	// A network rule needs the client's address. When the only address left is
	// a trusted proxy's (no X-Forwarded-For, or only trusted hops in it), the
	// client is unknown, and a rule broad enough to cover the proxy must not
	// let everyone through.
	if addr := s.clientAddr(r); addr.IsValid() && !s.trusted(addr) {
		for _, p := range g.Allow.Prefixes {
			if p.Contains(addr) {
				return true, "network"
			}
		}
	}
	if canonical && config.PathMatch(g.Allow.Paths, path) {
		return true, "path"
	}
	if c := claimedCrawler(r.UserAgent(), g.Allow.VerifiedCrawlers); c != nil && s.verifyCrawler(r.Context(), c, s.clientAddr(r)) {
		return true, "crawler=" + c.Name
	}
	return false, ""
}

// signedAgent returns the name of the configured agent whose key signed the
// request, if any. Deny paths apply before this, so a signed agent is treated as
// a known, cooperative client, not as an operator credential.
//
// limited reports that the agent is over its per_minute limit within scope (a
// gate or a site); name is set then too.
func (s *Server) signedAgent(r *http.Request, scope string, agents []config.SignedAgent) (name string, limited bool) {
	if len(agents) == 0 || r.Header.Get("Signature-Input") == "" {
		return "", false
	}
	req := httpsig.Request{
		Authority: s.requestAuthority(r), SignatureAgent: r.Header.Get("Signature-Agent"),
		SignatureInput: r.Header.Get("Signature-Input"), Signature: r.Header.Get("Signature"),
	}
	for _, a := range agents {
		res, err := httpsig.Verify(req, a.Parsed, s.now())
		if err != nil {
			continue
		}
		if a.Agent != "" && strings.Trim(strings.TrimSpace(req.SignatureAgent), `"`) != a.Agent {
			continue
		}
		if (a.RequireNonce && res.Nonce == "") || (a.MaxAge > 0 && res.Expires.Sub(res.Created) > a.MaxAge) {
			continue
		}
		if res.Nonce != "" {
			m := hmac.New(sha256.New, s.ring.Derive("agent-nonce", ""))
			m.Write([]byte(res.KeyID + "\x00" + res.Nonce))
			fresh, err := s.store.SetNX(r.Context(), "wba:"+base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16]), "1", time.Until(res.Expires)+time.Minute)
			if err != nil || !fresh {
				return "", false
			}
		}
		if a.PerMinute > 0 {
			n, err := s.store.Incr(r.Context(), "agr:"+scope+":"+a.Name, 1, time.Minute)
			if err != nil || n > int64(a.PerMinute) {
				return a.Name, true
			}
		}
		return a.Name, false
	}
	return "", false
}

// requestAuthority is the host and port the client addressed, which a signature
// covers as @authority.
func (s *Server) requestAuthority(r *http.Request) string {
	host, ok := s.forwardedHost(r)
	if !ok {
		return ""
	}
	return strings.ToLower(host)
}

// gatePages are the interstitial's own endpoints, which must load without a pass.
var gatePages = map[string]bool{gatePrefix + "/gate": true, gatePrefix + "/pass": true, gatePrefix + "/gate.js": true}

// canonicalPath returns the decoded path of a request target and whether the
// target was already in canonical form: no dot segments, no duplicate slashes,
// no encoded slash, backslash or control character, and decoding changes only
// characters that cannot change how a server maps the path.
func canonicalPath(uri string) (string, bool) {
	// A request target never carries a fragment, so one is a sign of tampering.
	if strings.Contains(uri, "#") {
		return "", false
	}
	raw, _, _ := strings.Cut(uri, "?")
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	lower := strings.ToLower(raw)
	// Encoded %, # and ? are refused too: an upstream that decodes twice would
	// read %252e as a dot, and one that re-parses a decoded path would read #
	// and ? as the end of it.
	for _, bad := range []string{"%2f", "%5c", "%2e", "%00", "%3b", "%25", "%23", "%3f", ";", "\\"} {
		if strings.Contains(lower, bad) {
			return "", false
		}
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.ContainsAny(decoded, "\\\x00\r\n\t") {
		return "", false
	}
	clean := pathpkg.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && clean != "/" {
		clean += "/"
	}
	return decoded, clean == decoded
}

// gateToken returns the name of the machine token the request carries, if any.
// Every configured token is compared, in constant time, so timing reveals
// neither which token matched nor how much of one did.
func (s *Server) gateToken(r *http.Request, g *config.Gate) string {
	if len(g.Allow.Tokens) == 0 {
		return ""
	}
	var candidates []string
	if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		candidates = append(candidates, strings.TrimSpace(v))
	}
	if g.Allow.TokenHeader != "" {
		if v := strings.TrimSpace(r.Header.Get(g.Allow.TokenHeader)); v != "" {
			candidates = append(candidates, v)
		}
	}
	found := ""
	for _, c := range candidates {
		if c == "" || len(c) > 512 {
			continue
		}
		sum := sha256.Sum256([]byte(c))
		for _, t := range g.Allow.Tokens {
			if subtle.ConstantTimeCompare(sum[:], t.Sum) == 1 {
				found = t.Name
			}
		}
	}
	return found
}

// safeReturn keeps the return target on the protected host: an absolute path,
// never a scheme-relative or backslash URL that browsers would treat as another
// host.
func safeReturn(target string) string {
	if !strings.HasPrefix(target, "/") || len(target) > 1 && (target[1] == '/' || target[1] == '\\') || strings.ContainsAny(target, "\\\r\n\t") {
		return "/"
	}
	if strings.HasPrefix(target, gatePrefix+"/") {
		return "/"
	}
	if u, err := url.Parse(target); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return target
}

// Notes the gate page can show above the check.
const (
	gateNoteNone   = ""
	gateNoteFailed = "failed"
	gateNoteResend = "resend"
	// gateNoteCookies: the check passed, but the browser came back without the
	// pass, so it does not keep cookies for the site.
	gateNoteCookies = "cookies"
)

func (s *Server) renderGate(w http.ResponseWriter, r *http.Request, g *config.Gate, target, note string, status int) {
	// The page and the widget share the visitor's language. The check form
	// carries it, so a failed check is shown in the language the visitor chose.
	hl := r.URL.Query().Get("hl")
	if r.Method == http.MethodPost {
		hl = r.PostForm.Get("hl")
	}
	widgetLang := pickLanguage(hl, r.Header.Get("Accept-Language"), "")
	lang := widgetLang
	t, ok := gateText[lang]
	if !ok {
		lang, t = "en", gateText["en"]
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' "+g.CaptchaURL+"; frame-src "+g.CaptchaURL+
		"; connect-src "+g.CaptchaURL+"; img-src 'self' data:; style-src "+demoStyleSrc+"; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types sweetcaptcha")
	help, ok := helpText[lang]
	if !ok {
		help = helpText["en"]
	}
	w.WriteHeader(status)
	err := gatePage.Execute(w, map[string]any{
		// Ways out for someone who cannot pass, which work without JavaScript.
		"HelpURL": g.CaptchaURL + "/v1/help?" + url.Values{"k": {g.SiteRef.SiteKey}, "l": {lang}}.Encode(), "HelpText": help.title,
		"SupportURL": g.SiteRef.SupportURL, "SupportText": help.back,
		"Lang": lang, "RTL": rtlLanguages[lang], "Title": t.title, "Intro": t.intro, "NoScript": t.noscript, "Continue": t.cont,
		"Failed": note == gateNoteFailed, "FailedText": t.failed, "Resend": note == gateNoteResend, "ResendText": t.resend, "Cookies": note == gateNoteCookies, "CookiesText": t.cookies, "Rate": s.passOverRateNow(r, g), "RateText": t.rate, "CSS": demoStyle,
		"Loader": g.CaptchaURL + "/v1/api.js", "SiteKey": g.SiteRef.SiteKey, "Return": target,
		"Action": gatePrefix + "/pass", "Script": gatePrefix + "/gate.js", "HL": widgetLang,
		"Page": gatePrefix + "/gate", "Languages": languageOptions(SupportedLanguages, widgetLang),
		"LanguageLabel": t.language, "Apply": t.apply,
	})
	if err != nil {
		slog.Debug("write gate page", "error", err)
	}
}

func (s *Server) handleGatePage(w http.ResponseWriter, r *http.Request) {
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		http.NotFound(w, r)
		return
	}
	target := safeReturn(r.URL.Query().Get("r"))
	// After a pass, /pass sends the browser here first. With the pass it goes
	// on to the page it asked for; without it, the browser drops the cookie,
	// and checking again would only loop, so the page says what to change.
	if r.URL.Query().Get("passed") == "1" {
		if _, ok := s.validPass(r, g, host); ok {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // target passed safeReturn: a same-host path.
			return
		}
		s.renderGate(w, r, g, target, gateNoteCookies, http.StatusOK)
		return
	}
	s.renderGate(w, r, g, target, gateNoteNone, http.StatusOK)
}

func (s *Server) handleGatePass(w http.ResponseWriter, r *http.Request) {
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target := safeReturn(r.PostForm.Get("r"))
	site := g.SiteRef
	addr := s.clientAddr(r)
	remote := ""
	if addr.IsValid() {
		remote = addr.String()
	}
	out := s.verify(r.Context(), verifyParams{Secret: site.Secret, Response: r.PostForm.Get("sc-response"), RemoteIP: remote})
	if out.err != "" || out.token.Action != gateAction || !strings.EqualFold(out.token.Host, host) {
		s.stats.Add(r.Context(), site.Name, stats.VerifyFail)
		s.renderGate(w, r, g, target, gateNoteFailed, http.StatusForbidden)
		return
	}
	s.stats.Add(r.Context(), site.Name, stats.Verified)
	s.stats.Add(r.Context(), site.Name, stats.GatePass)
	p := passClaims{Gate: g.Name, Host: host, Exp: s.now().Add(g.PassTTL).Unix(), UA: s.uaTag(r.UserAgent()), Issued: s.now().Unix()}
	if g.BindNetworkOn() {
		p.Net = s.networkPseudonym(addr)
	}
	value, err := s.passBox.Seal(p)
	if err != nil {
		slog.Error("seal pass", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	secure := s.gateSecure(r)
	name := passCookiePlain
	if secure {
		name = passCookieSecure
	}
	//nolint:gosec // Secure is set whenever the visitor uses HTTPS; plain-HTTP gates cannot use it.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(g.PassTTL / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	// Through the check page, which confirms the browser kept the pass.
	back := url.Values{"r": {target}, "passed": {"1"}}
	if hl := r.PostForm.Get("hl"); hl != "" {
		back.Set("hl", hl)
	}
	http.Redirect(w, r, gatePrefix+"/gate?"+back.Encode(), http.StatusSeeOther)
}
