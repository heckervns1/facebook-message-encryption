# facebook-message-encryption

Extension Chrome (Manifest V3) giúp mã hóa và giấu tin nhắn trên Facebook Messenger. Người không có extension và không có khóa thì không đọc được, lý tưởng là không nhận ra có tin ẩn.

Hướng tiếp cận: mã hóa đối xứng (AES-GCM + PBKDF2) rồi giấu chuỗi mã hóa bằng ký tự Unicode vô hình (khối Tags).

Chi tiết kế hoạch, lý thuyết và lộ trình xem trong [KE_HOACH.md](./KE_HOACH.md).

## Trạng thái

Đang phát triển. Lộ trình theo từng bước trong kế hoạch, mỗi phần hoàn thành sẽ được commit riêng.

## Cấu trúc dự kiến

- `KE_HOACH.md` : tài liệu kế hoạch và thiết kế
- `src/` : mã nguồn extension (sẽ thêm dần)
- `test/` : trang HTML test lõi crypto và lõi giấu tin
