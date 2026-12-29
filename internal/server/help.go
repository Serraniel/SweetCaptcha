package server

import (
	"html"
	"log/slog"
	"net/http"
	"strings"
)

// helpText is the page linked from the widget's error states. It gives practical
// advice without describing what the detection looks at. It has the widget's
// languages (web/src/frame/i18n.ts); TestPageTextsCoverWidgetLanguages checks
// that they stay in step.
//
//nolint:misspell // Translations, which an English spell checker misreads.
var helpText = map[string]struct {
	title, intro, back, language, apply string
	tips                                []string
}{
	"en": {
		title: "Verification help",
		intro: "If the verification on this site fails or keeps asking for more, these steps usually help:",
		tips: []string{
			"Allow JavaScript for this site and for the verification frame.",
			"If you use an extension that changes how your browser identifies itself, such as a user-agent switcher, turn it off for this site.",
			"With a VPN, Tor or a shared network, an extra step is expected. Complete it, or choose “I can't do this task” for a longer calculation instead.",
			"Reload the page and try again, or try another browser.",
			"There is no hurry. If you need longer for a task, choose “More time” when it is offered.",
			"After “too many attempts”, wait a minute before you try again.",
			"If none of this works, contact the site.",
		},
		back:     "Contact the site",
		language: "Language",
		apply:    "Apply",
	},
	"de": {
		title: "Hilfe zur Überprüfung",
		intro: "Wenn die Überprüfung auf dieser Seite fehlschlägt oder immer weitere Schritte verlangt, helfen meist diese Schritte:",
		tips: []string{
			"Erlaube JavaScript für diese Seite und für den Überprüfungsrahmen.",
			"Wenn du eine Erweiterung nutzt, die verändert, wie sich dein Browser ausgibt, etwa einen User-Agent-Wechsler, schalte sie für diese Seite aus.",
			"Mit VPN, Tor oder einem geteilten Netzwerk ist ein zusätzlicher Schritt normal. Löse ihn, oder wähle „Ich kann diese Aufgabe nicht lösen“ für eine längere Berechnung.",
			"Lade die Seite neu und versuche es erneut, oder nutze einen anderen Browser.",
			"Es eilt nicht. Wenn du für eine Aufgabe länger brauchst, wähle „Mehr Zeit“, sobald es angeboten wird.",
			"Nach „zu viele Versuche“ warte eine Minute, bevor du es erneut versuchst.",
			"Wenn nichts davon hilft, kontaktiere die Seite.",
		},
		back:     "Seite kontaktieren",
		language: "Sprache",
		apply:    "Übernehmen",
	},
	"fr": {
		title: "Aide à la vérification",
		intro: "Si la vérification sur ce site échoue ou demande toujours plus, ces étapes aident généralement :",
		tips: []string{
			"Autorisez JavaScript pour ce site et pour le cadre de vérification.",
			"Si vous utilisez une extension qui modifie la façon dont votre navigateur s'identifie, comme un changeur d'agent utilisateur, désactivez-la pour ce site.",
			"Avec un VPN, Tor ou un réseau partagé, une étape supplémentaire est normale. Effectuez-la, ou choisissez « Je ne peux pas faire cette tâche » pour un calcul plus long à la place.",
			"Rechargez la page et réessayez, ou essayez un autre navigateur.",
			"Rien ne presse. S’il vous faut plus de temps pour une tâche, choisissez « Plus de temps » lorsque c’est proposé.",
			"Après « trop d’essais », attendez une minute avant de réessayer.",
			"Si rien de cela ne fonctionne, contactez le site.",
		},
		back:     "Contacter le site",
		language: "Langue",
		apply:    "Appliquer",
	},
	"es": {
		title: "Ayuda con la verificación",
		intro: "Si la verificación de este sitio falla o sigue pidiendo más pasos, esto suele ayudar:",
		tips: []string{
			"Permite JavaScript para este sitio y para el marco de verificación.",
			"Si usas una extensión que cambia cómo se identifica tu navegador, como un cambiador de agente de usuario, desactívala para este sitio.",
			"Con una VPN, Tor o una red compartida, es normal un paso adicional. Complétalo, o elige «No puedo hacer esta tarea» para hacer un cálculo más largo en su lugar.",
			"Recarga la página y vuelve a intentarlo, o prueba con otro navegador.",
			"No hay prisa. Si necesitas más tiempo para una tarea, elige «Más tiempo» cuando aparezca.",
			"Tras «demasiados intentos», espera un minuto antes de volver a intentarlo.",
			"Si nada de esto funciona, ponte en contacto con el sitio.",
		},
		back:     "Contactar con el sitio",
		language: "Idioma",
		apply:    "Aplicar",
	},
	"pt": {
		title: "Ajuda com a verificação",
		intro: "Se a verificação deste site falhar ou continuar pedindo mais etapas, estas dicas costumam ajudar:",
		tips: []string{
			"Permita JavaScript para este site e para o quadro de verificação.",
			"Se você usa uma extensão que muda como o navegador se identifica, como um alternador de user-agent, desative-a para este site.",
			"Com VPN, Tor ou uma rede compartilhada, uma etapa extra é normal. Conclua-a, ou escolha “Não consigo fazer esta tarefa” para fazer um cálculo mais longo.",
			"Recarregue a página e tente novamente, ou use outro navegador.",
			"Não há pressa. Se precisar de mais tempo para uma tarefa, escolha «Mais tempo» quando aparecer.",
			"Depois de «demasiadas tentativas», aguarde um minuto antes de tentar novamente.",
			"Se nada disso funcionar, entre em contato com o site.",
		},
		back:     "Entrar em contato com o site",
		language: "Idioma",
		apply:    "Aplicar",
	},
	"it": {
		title: "Aiuto per la verifica",
		intro: "Se la verifica su questo sito non riesce o continua a chiedere altri passaggi, di solito questi suggerimenti aiutano:",
		tips: []string{
			"Consenti JavaScript per questo sito e per il riquadro di verifica.",
			"Se usi un'estensione che cambia il modo in cui il browser si identifica, come un selettore di user agent, disattivala per questo sito.",
			"Con una VPN, Tor o una rete condivisa è normale un passaggio in più. Completalo, oppure scegli «Non riesco a svolgere questo compito» per eseguire invece un calcolo più lungo.",
			"Ricarica la pagina e riprova, oppure prova un altro browser.",
			"Non c’è fretta. Se ti serve più tempo per un’attività, scegli «Più tempo» quando compare.",
			"Dopo «troppi tentativi», attendi un minuto prima di riprovare.",
			"Se nulla di tutto ciò funziona, contatta il sito.",
		},
		back:     "Contatta il sito",
		language: "Lingua",
		apply:    "Applica",
	},
	"nl": {
		title: "Hulp bij de verificatie",
		intro: "Als de verificatie op deze site mislukt of steeds meer vraagt, helpen deze stappen meestal:",
		tips: []string{
			"Sta JavaScript toe voor deze site en voor het verificatiekader.",
			"Gebruik je een extensie die verandert hoe je browser zich identificeert, zoals een user-agent-switcher, zet die dan uit voor deze site.",
			"Met een VPN, Tor of een gedeeld netwerk is een extra stap normaal. Voer die uit, of kies ‘Ik kan deze taak niet doen’ voor een langere berekening.",
			"Laad de pagina opnieuw en probeer het nog eens, of gebruik een andere browser.",
			"Er is geen haast. Heb je meer tijd nodig voor een taak, kies dan „Meer tijd” zodra dat verschijnt.",
			"Na „te veel pogingen” wacht je een minuut voordat je het opnieuw probeert.",
			"Helpt niets hiervan, neem dan contact op met de site.",
		},
		back:     "Contact opnemen met de site",
		language: "Taal",
		apply:    "Toepassen",
	},
	"pl": {
		title: "Pomoc w weryfikacji",
		intro: "Jeśli weryfikacja na tej stronie się nie udaje lub wciąż wymaga kolejnych kroków, zwykle pomagają te wskazówki:",
		tips: []string{
			"Zezwól na JavaScript dla tej strony i dla ramki weryfikacji.",
			"Jeśli używasz rozszerzenia, które zmienia sposób, w jaki przeglądarka się przedstawia, na przykład przełącznika user-agenta, wyłącz je dla tej strony.",
			"Przy VPN, Torze lub wspólnej sieci dodatkowy krok jest normalny. Wykonaj go albo wybierz „Nie mogę wykonać tego zadania”, aby zamiast tego wykonać dłuższe obliczenie.",
			"Odśwież stronę i spróbuj ponownie albo użyj innej przeglądarki.",
			"Nie ma pośpiechu. Jeśli potrzebujesz więcej czasu na zadanie, wybierz „Więcej czasu”, gdy się pojawi.",
			"Po komunikacie „zbyt wiele prób” odczekaj minutę przed kolejną próbą.",
			"Jeśli nic z tego nie pomaga, skontaktuj się ze stroną.",
		},
		back:     "Skontaktuj się ze stroną",
		language: "Język",
		apply:    "Zastosuj",
	},
	"cs": {
		title: "Nápověda k ověření",
		intro: "Pokud ověření na tomto webu selhává nebo stále vyžaduje další kroky, obvykle pomohou tyto rady:",
		tips: []string{
			"Povolte JavaScript pro tento web a pro ověřovací rámec.",
			"Pokud používáte rozšíření, které mění, jak se váš prohlížeč identifikuje, například přepínač user-agenta, vypněte ho pro tento web.",
			"S VPN, Torem nebo sdílenou sítí je další krok běžný. Dokončete ho, nebo zvolte „Tento úkol nezvládnu“ a místo toho proběhne delší výpočet.",
			"Načtěte stránku znovu a zkuste to znovu, nebo použijte jiný prohlížeč.",
			"Nespěchejte. Pokud potřebujete na úkol víc času, zvolte „Více času“, až se nabídne.",
			"Po hlášce „příliš mnoho pokusů“ počkejte minutu, než to zkusíte znovu.",
			"Pokud nic z toho nepomůže, kontaktujte provozovatele webu.",
		},
		back:     "Kontaktovat web",
		language: "Jazyk",
		apply:    "Použít",
	},
	"sv": {
		title: "Hjälp med verifieringen",
		intro: "Om verifieringen på den här webbplatsen misslyckas eller hela tiden ber om mer brukar de här stegen hjälpa:",
		tips: []string{
			"Tillåt JavaScript för den här webbplatsen och för verifieringsramen.",
			"Om du använder ett tillägg som ändrar hur webbläsaren identifierar sig, till exempel en user agent-växlare, stäng av det för den här webbplatsen.",
			"Med VPN, Tor eller ett delat nätverk är ett extra steg normalt. Slutför det, eller välj ”Jag kan inte göra den här uppgiften” för en längre beräkning i stället.",
			"Ladda om sidan och försök igen, eller prova en annan webbläsare.",
			"Det är ingen brådska. Behöver du längre tid för en uppgift, välj ”Mer tid” när det visas.",
			"Efter ”för många försök”, vänta en minut innan du försöker igen.",
			"Om inget av detta hjälper, kontakta webbplatsen.",
		},
		back:     "Kontakta webbplatsen",
		language: "Språk",
		apply:    "Använd",
	},
	"ru": {
		title: "Помощь с проверкой",
		intro: "Если проверка на этом сайте не проходит или постоянно требует новых шагов, обычно помогает следующее:",
		tips: []string{
			"Разрешите JavaScript для этого сайта и для окна проверки.",
			"Если вы пользуетесь расширением, которое меняет то, как браузер представляется, например переключателем user-agent, отключите его для этого сайта.",
			"При VPN, Tor или общей сети дополнительный шаг — это нормально. Пройдите его или выберите «Я не могу выполнить это задание», чтобы вместо этого выполнить более долгое вычисление.",
			"Обновите страницу и попробуйте снова или воспользуйтесь другим браузером.",
			"Спешить не нужно. Если вам нужно больше времени на задание, выберите «Больше времени», когда появится эта кнопка.",
			"После сообщения «слишком много попыток» подождите минуту, прежде чем пробовать снова.",
			"Если ничего не помогает, свяжитесь с владельцами сайта.",
		},
		back:     "Связаться с сайтом",
		language: "Язык",
		apply:    "Применить",
	},
	"uk": {
		title: "Допомога з перевіркою",
		intro: "Якщо перевірка на цьому сайті не вдається або постійно вимагає нових кроків, зазвичай допомагає таке:",
		tips: []string{
			"Дозвольте JavaScript для цього сайту та для вікна перевірки.",
			"Якщо ви користуєтеся розширенням, яке змінює те, як браузер себе ідентифікує, наприклад перемикачем user-agent, вимкніть його для цього сайту.",
			"З VPN, Tor або спільною мережею додатковий крок — це нормально. Пройдіть його або виберіть «Я не можу виконати це завдання», щоб натомість виконати довше обчислення.",
			"Оновіть сторінку й спробуйте ще раз або скористайтеся іншим браузером.",
			"Поспішати не треба. Якщо вам потрібно більше часу на завдання, виберіть «Більше часу», коли з’явиться ця кнопка.",
			"Після повідомлення «забагато спроб» зачекайте хвилину, перш ніж пробувати знову.",
			"Якщо нічого не допомагає, зверніться до власників сайту.",
		},
		back:     "Зв'язатися із сайтом",
		language: "Мова",
		apply:    "Застосувати",
	},
	"tr": {
		title: "Doğrulama yardımı",
		intro: "Bu sitedeki doğrulama başarısız olursa veya sürekli yeni adımlar isterse genellikle şu adımlar yardımcı olur:",
		tips: []string{
			"Bu site ve doğrulama çerçevesi için JavaScript'e izin verin.",
			"Tarayıcınızın kendini tanıtma biçimini değiştiren bir eklenti, örneğin bir kullanıcı aracısı değiştirici kullanıyorsanız, bu site için kapatın.",
			"VPN, Tor veya paylaşılan bir ağ kullanırken ek bir adım normaldir. Bu adımı tamamlayın ya da bunun yerine daha uzun bir hesaplama için “Bu görevi yapamıyorum” seçeneğini seçin.",
			"Sayfayı yenileyip tekrar deneyin veya başka bir tarayıcı kullanın.",
			"Acele etmeyin. Bir görev için daha fazla zamana ihtiyacınız varsa, sunulduğunda “Daha fazla süre” seçeneğini seçin.",
			"“Çok fazla deneme” uyarısından sonra yeniden denemeden önce bir dakika bekleyin.",
			"Bunların hiçbiri işe yaramazsa siteyle iletişime geçin.",
		},
		back:     "Siteyle iletişime geçin",
		language: "Dil",
		apply:    "Uygula",
	},
	"ar": {
		title: "مساعدة في التحقق",
		intro: "إذا فشل التحقق على هذا الموقع أو ظل يطلب المزيد، فعادةً ما تساعد هذه الخطوات:",
		tips: []string{
			"اسمح بتشغيل JavaScript لهذا الموقع ولإطار التحقق.",
			"إذا كنت تستخدم إضافة تغيّر طريقة تعريف متصفحك بنفسه، مثل أداة تبديل وكيل المستخدم، فأوقفها لهذا الموقع.",
			"عند استخدام VPN أو Tor أو شبكة مشتركة تكون الخطوة الإضافية أمراً متوقعاً. أكملها، أو اختر «لا أستطيع أداء هذه المهمة» لإجراء حساب أطول بدلاً منها.",
			"أعد تحميل الصفحة وحاول مرة أخرى، أو جرّب متصفحاً آخر.",
			"لا داعي للعجلة. إذا احتجت إلى وقت أطول لمهمة، فاختر «مزيد من الوقت» عندما يظهر.",
			"بعد رسالة «محاولات كثيرة»، انتظر دقيقة قبل أن تحاول مرة أخرى.",
			"إذا لم ينجح أي من ذلك، فتواصل مع الموقع.",
		},
		back:     "التواصل مع الموقع",
		language: "اللغة",
		apply:    "تطبيق",
	},
	"hi": {
		title: "सत्यापन में सहायता",
		intro: "अगर इस साइट पर सत्यापन विफल हो जाता है या बार-बार और कदम माँगता है, तो ये उपाय आमतौर पर मदद करते हैं:",
		tips: []string{
			"इस साइट और सत्यापन फ़्रेम के लिए JavaScript की अनुमति दें।",
			"अगर आप ऐसा एक्सटेंशन इस्तेमाल करते हैं जो आपके ब्राउज़र की पहचान बदलता है, जैसे यूज़र-एजेंट स्विचर, तो इस साइट के लिए उसे बंद कर दें।",
			"VPN, Tor या साझा नेटवर्क पर एक अतिरिक्त कदम सामान्य है। उसे पूरा करें, या इसके बजाय लंबी गणना के लिए “मैं यह काम नहीं कर सकता” चुनें।",
			"पेज को फिर से लोड करके दोबारा कोशिश करें, या कोई दूसरा ब्राउज़र आज़माएँ।",
			"जल्दबाज़ी की ज़रूरत नहीं है। अगर किसी कार्य के लिए आपको अधिक समय चाहिए, तो दिखाई देने पर “और समय” चुनें।",
			"“बहुत अधिक प्रयास” के बाद, फिर से कोशिश करने से पहले एक मिनट रुकें।",
			"अगर इनमें से कुछ भी काम न करे, तो साइट से संपर्क करें।",
		},
		back:     "साइट से संपर्क करें",
		language: "भाषा",
		apply:    "लागू करें",
	},
	"id": {
		title: "Bantuan verifikasi",
		intro: "Jika verifikasi di situs ini gagal atau terus meminta langkah tambahan, langkah-langkah berikut biasanya membantu:",
		tips: []string{
			"Izinkan JavaScript untuk situs ini dan untuk bingkai verifikasi.",
			"Jika Anda memakai ekstensi yang mengubah cara browser mengidentifikasi dirinya, misalnya pengubah user agent, matikan untuk situs ini.",
			"Dengan VPN, Tor, atau jaringan bersama, langkah tambahan adalah hal yang wajar. Selesaikan langkah itu, atau pilih “Saya tidak bisa mengerjakan tugas ini” untuk menjalankan perhitungan yang lebih lama.",
			"Muat ulang halaman dan coba lagi, atau gunakan browser lain.",
			"Tidak perlu terburu-buru. Jika Anda butuh waktu lebih lama untuk tugas, pilih “Tambah waktu” saat ditawarkan.",
			"Setelah “terlalu banyak percobaan”, tunggu satu menit sebelum mencoba lagi.",
			"Jika semua ini tidak berhasil, hubungi situs tersebut.",
		},
		back:     "Hubungi situs",
		language: "Bahasa",
		apply:    "Terapkan",
	},
	"vi": {
		title: "Trợ giúp xác minh",
		intro: "Nếu việc xác minh trên trang này không thành công hoặc cứ yêu cầu thêm bước, những cách sau thường giúp ích:",
		tips: []string{
			"Cho phép JavaScript cho trang này và cho khung xác minh.",
			"Nếu bạn dùng tiện ích thay đổi cách trình duyệt tự nhận dạng, chẳng hạn công cụ đổi user agent, hãy tắt nó cho trang này.",
			"Khi dùng VPN, Tor hoặc mạng dùng chung, việc có thêm một bước là bình thường. Hãy hoàn thành bước đó, hoặc chọn “Tôi không làm được nhiệm vụ này” để thực hiện một phép tính lâu hơn.",
			"Tải lại trang và thử lại, hoặc dùng trình duyệt khác.",
			"Không cần vội. Nếu cần thêm thời gian cho một nhiệm vụ, hãy chọn “Thêm thời gian” khi tùy chọn này xuất hiện.",
			"Sau thông báo “quá nhiều lần thử”, hãy đợi một phút trước khi thử lại.",
			"Nếu không cách nào hiệu quả, hãy liên hệ với trang web.",
		},
		back:     "Liên hệ với trang web",
		language: "Ngôn ngữ",
		apply:    "Áp dụng",
	},
	"zh": {
		title: "验证帮助",
		intro: "如果本站的验证失败或不断要求更多步骤，以下方法通常会有帮助：",
		tips: []string{
			"允许本站及验证框架运行 JavaScript。",
			"如果您使用了会改变浏览器身份标识的扩展程序（例如用户代理切换器），请对本站停用它。",
			"使用 VPN、Tor 或共享网络时，多一个步骤是正常的。请完成该步骤，或选择“我无法完成此任务”，改为进行更长时间的计算。",
			"刷新页面后重试，或换一个浏览器。",
			"不必着急。如果完成任务需要更多时间，请在出现时选择“延长时间”。",
			"看到“尝试次数过多”后，请等待一分钟再试。",
			"如果以上方法都无效，请联系本站。",
		},
		back:     "联系本站",
		language: "语言",
		apply:    "应用",
	},
	"zh-TW": {
		title: "驗證說明",
		intro: "如果本站的驗證失敗或不斷要求更多步驟，以下方法通常會有幫助：",
		tips: []string{
			"允許本站及驗證框架執行 JavaScript。",
			"如果您使用會改變瀏覽器身分識別的擴充功能（例如使用者代理程式切換器），請對本站停用它。",
			"使用 VPN、Tor 或共用網路時，多一個步驟是正常的。請完成該步驟，或選擇「我無法完成此任務」，改為進行較長時間的計算。",
			"重新載入頁面後再試一次，或改用其他瀏覽器。",
			"不必著急。如果完成任務需要更多時間，請在出現時選擇「延長時間」。",
			"看到「嘗試次數過多」後，請等待一分鐘再試。",
			"如果以上方法都無效，請聯絡本站。",
		},
		back:     "聯絡本站",
		language: "語言",
		apply:    "套用",
	},
	"ja": {
		title: "確認についてのヘルプ",
		intro: "このサイトの確認がうまくいかない場合や、何度も追加の手順を求められる場合は、次の方法で解決することがよくあります。",
		tips: []string{
			"このサイトと確認用フレームで JavaScript を許可してください。",
			"ユーザーエージェント切り替えなど、ブラウザーの名乗り方を変える拡張機能を使っている場合は、このサイトではオフにしてください。",
			"VPN、Tor、共有ネットワークを使っている場合、追加の手順が出るのは通常のことです。手順を完了するか、「この課題ができません」を選んで代わりに長めの計算を行ってください。",
			"ページを再読み込みしてもう一度試すか、別のブラウザーをお試しください。",
			"急ぐ必要はありません。タスクにもっと時間が必要な場合は、表示されたら「時間を延長」を選んでください。",
			"「試行回数が多すぎます」と表示されたら、1分待ってからもう一度お試しください。",
			"どれもうまくいかない場合は、サイトにお問い合わせください。",
		},
		back:     "サイトに問い合わせる",
		language: "言語",
		apply:    "適用",
	},
	"ko": {
		title: "확인 도움말",
		intro: "이 사이트의 확인이 실패하거나 계속 추가 단계를 요구하면 다음 방법이 대개 도움이 됩니다.",
		tips: []string{
			"이 사이트와 확인 프레임에서 JavaScript를 허용하세요.",
			"사용자 에이전트 변경기처럼 브라우저가 자신을 소개하는 방식을 바꾸는 확장 프로그램을 쓰고 있다면 이 사이트에서는 꺼 주세요.",
			"VPN, Tor 또는 공용 네트워크를 쓰면 추가 단계가 나오는 것이 정상입니다. 그 단계를 완료하거나, 대신 더 긴 계산을 하려면 ‘이 과제를 할 수 없습니다’를 선택하세요.",
			"페이지를 새로 고친 뒤 다시 시도하거나 다른 브라우저를 사용해 보세요.",
			"서두를 필요 없습니다. 과제에 시간이 더 필요하면 표시될 때 ‘시간 연장’을(를) 선택하세요.",
			"‘시도가 너무 많습니다’가 표시되면 1분 기다린 후 다시 시도하세요.",
			"어떤 방법도 통하지 않으면 사이트에 문의하세요.",
		},
		back:     "사이트에 문의",
		language: "언어",
		apply:    "적용",
	},
}

func (s *Server) handleHelp(w http.ResponseWriter, r *http.Request) {
	lang := pickLanguage(r.URL.Query().Get("l"), r.Header.Get("Accept-Language"), "")
	t, ok := helpText[lang]
	if !ok {
		lang, t = "en", helpText["en"]
	}
	support := ""
	if site, ok := s.sites[r.URL.Query().Get("k")]; ok && site.SupportURL != "" {
		support = site.SupportURL
	}
	var b strings.Builder
	dir := ""
	if rtlLanguages[lang] {
		dir = ` dir="rtl"`
	}
	b.WriteString(`<!doctype html><html lang="` + lang + `"` + dir + `><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` +
		html.EscapeString(t.title) + `</title><style>` + demoCSS + `</style><main><h1>` + html.EscapeString(t.title) + `</h1><p>` +
		html.EscapeString(t.intro) + `</p><ol>`)
	for _, tip := range t.tips {
		b.WriteString(`<li>` + html.EscapeString(tip) + `</li>`)
	}
	b.WriteString(`</ol>`)
	if support != "" {
		b.WriteString(`<p><a href="` + html.EscapeString(support) + `" rel="noopener">` + html.EscapeString(t.back) + `</a></p>`)
	}
	b.WriteString(`<form method="get" action="/v1/help"><input type="hidden" name="k" value="` + html.EscapeString(r.URL.Query().Get("k")) +
		`"><label for="l">` + html.EscapeString(t.language) + `</label> <select id="l" name="l">`)
	for _, o := range languageOptions(SupportedLanguages, lang) {
		sel := ""
		if o.Selected {
			sel = " selected"
		}
		b.WriteString(`<option value="` + o.Code + `" lang="` + o.Code + `"` + sel + `>` + html.EscapeString(o.Name) + `</option>`)
	}
	b.WriteString(`</select> <button type="submit">` + html.EscapeString(t.apply) + `</button></form>`)
	b.WriteString(`</main>`)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src "+demoStyleSrc+"; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"+noTrustedTypes)
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("Vary", "Accept-Language")
	if _, err := w.Write([]byte(b.String())); err != nil { //nolint:gosec // Every value is HTML-escaped.
		slog.Debug("write help", "error", err)
	}
}
