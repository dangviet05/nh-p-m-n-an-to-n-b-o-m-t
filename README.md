# Hệ thống Xác thực SecureAuth

Một dự án Flask nhỏ minh họa hệ thống xác thực mật khẩu an toàn với lưu trữ mật khẩu được mã hóa bằng bcrypt, Argon2id và PBKDF2. Ứng dụng có giao diện trình duyệt để đăng ký, đăng nhập, đổi mật khẩu, kiểm tra cơ sở dữ liệu và đo hiệu năng.

## Tính năng

- Đăng ký người dùng mới với lựa chọn thuật toán băm:
  - `bcrypt`
  - `argon2id`
  - `pbkdf2`
- Đăng nhập với cơ chế khóa tài khoản sau nhiều lần nhập sai
- Đổi mật khẩu yêu cầu xác thực mật khẩu hiện tại
- Xem thông tin người dùng và nhật ký đăng nhập trong phần giám sát
- Đo hiệu năng các thuật toán băm trên máy chủ

## Cấu trúc dự án

- `app.py` - Ứng dụng Flask và logic xác thực phía máy chủ
- `templates/index.html` - Mẫu giao diện người dùng trang đơn
- `static/app.js` - Logic client-side và gọi API
- `static/style.css` - Styles cho giao diện
- `test_auth.py` - Bộ kiểm thử đơn vị cho đăng ký, đăng nhập, khóa tài khoản và đổi mật khẩu
- `auth_system.db` - Tệp cơ sở dữ liệu SQLite được tạo khi chạy

## Yêu cầu

- Python 3.8 trở lên (đã thử nghiệm với Python 3.13)
- `Flask`
- Tùy chọn nhưng nên cài:
  - `bcrypt`
  - `argon2-cffi`

## Cài đặt

1. Mở terminal trong thư mục dự án.
2. Tạo và kích hoạt môi trường ảo (khuyến nghị):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

3. Cài Flask và những thư viện tùy chọn:

```powershell
pip install Flask
pip install bcrypt argon2-cffi
```

Nếu không cài `bcrypt` hoặc `argon2-cffi`, ứng dụng sẽ dùng PBKDF2 làm phương án dự phòng cho các thuật toán đó.

## Chạy ứng dụng

Khởi động server Flask:

```powershell
python app.py
```

Mở trình duyệt và truy cập:

```text
http://127.0.0.1:5000/
```

## Cách sử dụng

- Dùng form **Đăng ký Tài khoản** để tạo người dùng mới.
- Dùng form **Đăng nhập Hệ thống** để đăng nhập.
- Dùng tab **Đổi Mật khẩu** để thay đổi mật khẩu.
- Dùng tab **Giám sát DB** để xem người dùng và nhật ký đăng nhập.
- Dùng tab **Kiểm tra Hiệu năng** để so sánh tốc độ các thuật toán băm.

## Khắc phục lỗi

- Nếu xuất hiện lỗi kết nối, hãy kiểm tra rằng `app.py` đang chạy và lắng nghe ở `127.0.0.1:5000`.
- Nếu đăng ký báo lỗi JSON, hãy đảm bảo dữ liệu gửi lên là JSON hợp lệ.
- Nếu server không truy cập được, mở terminal chạy `python app.py` và xem có lỗi khởi động không.

## Ghi chú

- Không có tài khoản mặc định sẵn trong hệ thống.
- Tài khoản phải được tạo qua form đăng ký.
- Mật khẩu chỉ được lưu dưới dạng hash đã thêm salt trong `auth_system.db`.

## Kiểm thử

Chạy bộ kiểm thử bằng lệnh:

```powershell
python -m unittest test_auth.py
```
