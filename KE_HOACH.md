# Kế hoạch triển khai: Extension mã hóa và giấu tin nhắn Facebook

Tài liệu này mô tả mục tiêu, lý thuyết nền, kiến trúc, phương pháp từng phần, lộ trình và cách kiểm thử cho dự án. Mục tiêu là làm được một extension Chrome (Manifest V3) giúp mã hóa và giấu tin nhắn trên Facebook Messenger, sao cho người không có extension và không có khóa thì không đọc được, lý tưởng là không nhận ra có tin ẩn.

## 1. Mục tiêu và phạm vi

Mục tiêu chính:

- Người gửi soạn tin bình thường, extension tự mã hóa và giấu phần bí mật.
- Người nhận có extension và đúng khóa thì đọc được bản rõ, người khác chỉ thấy một tin trông vô hại.
- Khóa do người dùng tự kiểm soát, Facebook không bao giờ thấy bản rõ.

Trong phạm vi:

- Chạy trên `facebook.com`, `messenger.com`, `web.facebook.com` qua trình duyệt desktop.
- Mã hóa đối xứng bằng một mật khẩu hoặc PIN chia sẻ trước.
- Giấu chuỗi mã hóa bằng ký tự Unicode vô hình.

Ngoài phạm vi (giai đoạn đầu):

- App điện thoại (người nhận đọc trên app sẽ chỉ thấy chuỗi hoặc tin trống).
- Trao đổi khóa tự động (để dành cho phần mở rộng).
- Giấu metadata (ai nhắn ai, lúc nào): extension không che được.

## 2. Mô hình đe dọa

Phần này quyết định thiết kế, nên làm trước khi viết code. Cần trả lời: bảo vệ cái gì, trước ai.

Bảo vệ được:

- Nội dung tin nhắn trước bất kỳ ai không có khóa, kể cả người cầm được tài khoản hoặc máy của bạn mà không biết PIN.
- Trước người đọc lướt: nếu dùng giấu tin tốt, họ không thấy có gì bất thường.

Không bảo vệ được:

- Metadata: Facebook vẫn biết hai người có trao đổi, thời điểm, tần suất.
- Người soi kỹ: ai copy tin dán vào trình xem mã hex sẽ thấy ký tự ẩn. Giấu tin chỉ qua được mắt thường.
- Nếu khóa tĩnh bị lộ thì mọi tin cũ mã bằng khóa đó đều đọc được (không có forward secrecy ở giai đoạn đầu).

Giả định đối thủ: người ngoài tò mò, người tạm cầm máy, chứ không phải Facebook chủ động phân tích hay một bên có năng lực phá mã. Với đồ án và dùng cá nhân, mức này hợp lý.

## 3. Lý thuyết nền tảng

### 3.1 Mã hóa đối xứng và authenticated encryption

Dùng AES-GCM qua Web Crypto API của trình duyệt. Không tự cài thuật toán.

- AES-GCM vừa mã hóa vừa xác thực toàn vẹn: giải mã sai khóa hoặc ciphertext bị sửa sẽ báo lỗi thay vì ra rác, nên không cần thêm HMAC riêng.
- Mỗi tin cần một IV (nonce) ngẫu nhiên 12 byte, không bao giờ lặp lại với cùng một khóa. IV gửi kèm ciphertext, không cần bí mật.

### 3.2 Dẫn xuất khóa từ mật khẩu (KDF)

Người dùng nhập PIN hoặc mật khẩu, không phải khóa 256 bit. Cần một hàm dẫn xuất khóa chậm để chống dò:

- Dùng PBKDF2 với SHA-256, số vòng lặp cao (ví dụ 100000 trở lên, extension tham khảo chỉ dùng 10000 là hơi thấp), ra khóa AES 256 bit.
- Mỗi lần mã hóa sinh một salt ngẫu nhiên, derive khóa từ PIN và salt đó. Salt gửi kèm. Salt khác nhau làm hai tin cùng nội dung ra khác nhau và chống bảng tra sẵn.
- Có thể cache khóa theo cặp PIN và salt để đỡ tính lại, nhưng không bắt buộc.

Lưu ý đánh đổi: salt ngẫu nhiên mỗi tin thì an toàn hơn nhưng payload dài hơn. Nếu muốn ngắn, có thể derive một khóa cho cả cuộc trò chuyện với salt cố định theo hội thoại, chấp nhận an toàn thấp hơn chút.

### 3.3 Giấu tin trong văn bản (text steganography)

Dùng khối Unicode Tags (`U+E0000` tới `U+E007F`). Các ký tự này không hiển thị gì trên hầu hết giao diện, nên chèn vào giữa một tin bình thường thì mắt không thấy.

Nguyên tắc encode (tham khảo cách extension làm):

- Chọn một bảng ký tự tag làm chữ số, ví dụ 26 ký tự, tức cơ số 26.
- Mỗi ký tự của chuỗi cần giấu lấy code point, đổi sang cơ số đó, pad về số chữ số cố định đủ phủ toàn bộ Unicode (với cơ số 26 thì cần 5 chữ số vì 26 mũ 5 lớn hơn 0x110000).
- Map mỗi chữ số thành một ký tự tag, nối lại. Thêm một ký tự mốc đầu và một ký tự mốc cuối để lúc giải mã biết đoạn ẩn bắt đầu và kết thúc ở đâu.
- Decode làm ngược: tìm đoạn giữa hai mốc, cắt từng cụm cố định, dựng lại code point.

Hệ quả cần nhớ: mỗi ký tự gốc nở ra nhiều ký tự ẩn (cơ số 26 thì gấp 5). Chuỗi base64 của ciphertext vốn đã dài, nhân thêm lần nữa, nên payload ẩn rất to. Đây là lý do nên giữ tin bí mật ngắn.

### 3.4 Trao đổi khóa (phần mở rộng, chưa làm ngay)

Giai đoạn đầu dùng PIN chia sẻ trước qua kênh khác. Khi nâng cấp, có thể dùng ECDH: mỗi người một cặp khóa public và private, trao public key cho nhau, hai bên tự tính ra cùng một khóa chung mà không cần thống nhất mật khẩu. Web Crypto hỗ trợ sẵn đường cong P-256.

## 4. Kiến trúc hệ thống

Extension Manifest V3 gồm các phần:

- Content script: chạy sớm (`document_start`), nhiệm vụ chính là bơm một script vào page context và chuyển trạng thái (bật tắt, PIN) cho nó. Content script bị cô lập nên không với được biến nội bộ của Facebook, do đó mới cần bơm script.
- Injected page script: chạy trong context của trang, chứa toàn bộ logic mã hóa, giấu tin và móc vào ô chat.
- Popup hoặc options page: giao diện bật tắt và nhập PIN, quản lý khóa theo từng cuộc trò chuyện nếu muốn.
- Storage: dùng `chrome.storage`. PIN nên để trong `chrome.storage.session` để hết phiên là xóa, trạng thái bật tắt để trong `chrome.storage.sync`.
- Giao tiếp giữa content script và injected script qua `CustomEvent` trên `window`.

## 5. Phương pháp từng phần

### 5.1 Lõi mã hóa (ưu tiên làm trước, độc lập với Facebook)

Hai hàm bất đồng bộ dùng Web Crypto:

- `encrypt(plaintext, pin)`: sinh salt và IV ngẫu nhiên, derive khóa bằng PBKDF2, gọi `crypto.subtle.encrypt` với AES-GCM, ghép `version || salt || iv || ciphertext`, trả về base64 kèm một tiền tố marker để nhận biết đây là tin đã mã hóa.
- `decrypt(payload, pin)`: tách marker, base64 decode, cắt các trường, derive lại khóa, gọi `crypto.subtle.decrypt`. Bắt lỗi để khi sai PIN thì trả null thay vì vỡ.

Tiêu chí hoàn thành: encrypt rồi decrypt lại ra đúng bản gốc, sai PIN thì thất bại sạch sẽ.

### 5.2 Lõi giấu tin (độc lập, làm song song)

Hai hàm thuần, không phụ thuộc trình duyệt:

- `encode(str)`: biến chuỗi thành ký tự ẩn theo mục 3.3.
- `decode(str)`: trích lại chuỗi từ ký tự ẩn, và một hàm phụ kiểm tra một tin có chứa đoạn ẩn hay không.

Tiêu chí hoàn thành: encode rồi decode ra đúng chuỗi gốc, kể cả chuỗi có ký tự Unicode ngoài ASCII và emoji.

### 5.3 Định dạng tin và versioning

Thống nhất một định dạng cố định ngay từ đầu để sau này đổi thuật toán vẫn đọc được tin cũ. Gợi ý: một byte hoặc một ký tự version ở đầu, rồi tới salt, iv, ciphertext. Nên có marker riêng cho tin đã mã hóa để phân biệt với tin chỉ giấu mà không mã.

Luồng khi gửi: người dùng bọc phần bí mật trong một cặp ký tự quy ước (ví dụ `>bí mật<`), extension bắt pattern đó, mã hóa phần trong ngoặc, encode thành ký tự ẩn, rồi thay vào một tin mồi.

Luồng khi nhận: extension quét tin đến, thấy có đoạn ẩn thì decode, nếu là tin mã hóa thì giải mã bằng PIN hiện tại và hiện bản rõ, không có PIN thì ẩn đi hoặc báo là tin đã mã hóa.

### 5.4 Móc vào ô chat của Facebook

Đây là phần khó nhất và dễ vỡ nhất. Hai hướng:

- Hướng an toàn, nên làm trước: thêm một ô nhập riêng của extension (trong popup hoặc chèn cạnh ô chat). Người dùng gõ vào đó, bấm nút, extension mã hóa và encode rồi chèn kết quả vào ô chat bằng cách giả lập dán. Người dùng tự bấm gửi. Cách này không phụ thuộc cấu trúc nội bộ của Facebook.
- Hướng nâng cao, tham khảo từ extension có sẵn: dùng loader nội bộ của Facebook (`window.requireLazy`) để lấy các module xử lý text của trình soạn (Lexical), rồi bọc đè hàm serialize text lúc gửi và hàm render text lúc nhận. Cách này mượt nhưng bám vào tên module nội bộ, Facebook đổi là hỏng, cần cơ chế chờ và bắt lỗi.

Khuyến nghị: làm xong hướng an toàn cho chạy được đã, rồi mới thử hướng nâng cao.

### 5.5 Quản lý khóa

- Giai đoạn đầu: một PIN cho tất cả, nhập trong popup, lưu ở `chrome.storage.session`.
- Nâng cấp: PIN theo từng cuộc trò chuyện, lấy id hội thoại từ URL để chọn đúng khóa.
- Hai người phải thống nhất PIN qua kênh khác (gặp trực tiếp, gọi điện). Không gửi PIN qua chính Messenger.

## 6. Lộ trình triển khai

Chia nhỏ để mỗi bước chạy được và kiểm thử được:

1. Trang HTML thuần test lõi crypto: hai ô nhập, nút mã hóa và giải mã bằng AES-GCM và PBKDF2. Xác nhận roundtrip đúng. Đây là bước nên tự làm trước tiên.
2. Trang HTML thuần test lõi giấu tin: encode và decode ký tự ẩn, xác nhận roundtrip với cả tiếng Việt và emoji.
3. Ghép hai lõi: mã hóa rồi encode, decode rồi giải mã, chốt định dạng tin và version.
4. Dựng khung extension: manifest, popup nhập PIN, lưu storage, content script bơm injected script, truyền trạng thái qua CustomEvent.
5. Giải mã hiển thị trên trang thật: tự dán một chuỗi đã mã hóa vào chat và kiểm tra extension decode và hiện bản rõ.
6. Mã hóa khi gửi theo hướng an toàn: ô nhập riêng, chèn kết quả vào ô chat.
7. Nếu còn thời gian: hướng nâng cao móc `requireLazy`, rồi tới trao đổi khóa ECDH và khóa theo hội thoại.

## 7. Kế hoạch kiểm thử

- Unit test cho lõi crypto: roundtrip, sai PIN thất bại, hai lần mã cùng nội dung ra khác nhau (do salt và IV ngẫu nhiên).
- Unit test cho lõi giấu tin: roundtrip với ASCII, tiếng Việt có dấu, emoji, chuỗi rỗng, chuỗi dài.
- Test quan trọng và phải làm sớm: gửi thử vài tin có chèn ký tự tag và zero-width qua Messenger, rồi kiểm tra bên nhận còn giữ nguyên các ký tự đó không. Nếu Facebook lọc hoặc chuẩn hóa mất thì phải chọn lại bộ ký tự giấu. Đây là rủi ro có thể làm sập cả hướng tiếp cận.
- Test hai máy hoặc hai tài khoản thật: một bên gửi, một bên nhận, xác nhận đọc được khi cùng PIN và không đọc được khi khác PIN.
- Test tin mồi: xác nhận người không có extension chỉ thấy tin mồi, không thấy ký tự lạ.

## 8. Rủi ro và hạn chế

- Facebook đổi DOM và tên module nội bộ liên tục, lại làm rối class name, nên bám vào thứ ổn định hơn như `role`, `aria-label`, `dir`. Extension sẽ thỉnh thoảng hỏng và phải sửa.
- Facebook có thể lọc hoặc chuẩn hóa Unicode khi gửi, làm mất ký tự ẩn.
- Payload nở nhiều lần, chỉ hợp tin ngắn.
- Không dùng được trên app điện thoại.
- Khóa tĩnh không có forward secrecy.
- Messenger đã có mã hóa đầu cuối mặc định, nên giá trị thêm của extension là người dùng tự kiểm soát khóa và chống người cầm được tài khoản hoặc máy.

## 9. Mở rộng tương lai

- Trao đổi khóa bằng ECDH, bỏ việc chia sẻ PIN thủ công.
- Khóa riêng theo từng cuộc trò chuyện.
- Xoay khóa định kỳ để có phần nào forward secrecy.
- Cải thiện tin mồi cho tự nhiên hơn, giảm khả năng bị nghi.

## 10. Tham chiếu kỹ thuật

- Web Crypto API: `crypto.subtle.encrypt`, `crypto.subtle.decrypt`, `crypto.subtle.deriveKey`, `crypto.subtle.importKey`, với AES-GCM và PBKDF2.
- Khối Unicode Tags: `U+E0000` tới `U+E007F`, cùng các ký tự zero-width như `U+200C`.
- Chrome Extensions Manifest V3: `content_scripts`, `web_accessible_resources`, `chrome.storage`, giao tiếp page context qua `CustomEvent`.
- Bản tham khảo đã bóc: extension Invisible Message for Facebook, source nằm trong thư mục `_invisible_ext` của dự án (không đưa lên repo).
