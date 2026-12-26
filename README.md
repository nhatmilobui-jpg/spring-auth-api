# Spring Boot Authentication API (Best Practice)

Dự án mẫu REST API xác thực chuẩn bảo mật sử dụng **Java 21 + Spring Boot 3.3.5**, **PostgreSQL + Hibernate**, **JWT trong HttpOnly Cookie + Refresh Token Rotation (Reuse Detection)**, **Argon2id**, **Bucket4j Rate Limiting**, và **Docker Compose**.

## Tính năng chính
- **JWT + HttpOnly Cookie**: Access Token ngắn hạn (15 phút) & Refresh Token dạng opaque dài hạn (7 ngày) băm SHA-256 lưu trong PostgreSQL.
- **Token Rotation & Reuse Detection**: Mỗi lần gọi `/refresh` sẽ thu hồi token cũ và cấp cặp mới; nếu phát hiện token cũ bị dùng lại sẽ tự động thu hồi toàn bộ phiên của người dùng.
- **Argon2id Password Hashing**: Chuẩn băm mật khẩu khuyến nghị bởi OWASP.
- **Rate Limiting (Bucket4j)**: Giới hạn 10 request/phút trên mỗi IP cho `/login` và `/register`.
- **RBAC**: Phân quyền `USER` / `ADMIN` (`/api/v1/admin/status`).
- **Validation & Global Error Handling**: Jakarta Validation + `@RestControllerAdvice`.
- **Security Headers & CORS**: CSP, X-Frame-Options, XSS Protection, cấu hình CORS allow credentials.
- **Swagger UI**: `/swagger-ui.html`.

## Chạy nhanh bằng Docker Compose
```bash
cp .env.example .env
docker compose up --build
```
API chạy tại: `http://localhost:8080`  
Swagger UI: `http://localhost:8080/swagger-ui.html`

## Danh sách Endpoint
| Method | Path | Quyền | Mô tả |
|--------|------|-------|-------|
| POST | `/api/v1/auth/register` | Public | Đăng ký tài khoản & set cookie |
| POST | `/api/v1/auth/login` | Public | Đăng nhập & set cookie |
| POST | `/api/v1/auth/refresh` | Public | Xoay vòng Refresh Token & cấp Access Token mới |
| POST | `/api/v1/auth/logout` | Public | Thu hồi Refresh Token & xóa cookie |
| GET | `/api/v1/auth/me` | Authenticated | Lấy thông tin người dùng hiện tại |
| GET | `/api/v1/admin/status` | `ADMIN` | Kiểm tra phân quyền Admin |

## Test nhanh với cURL
```bash
# 1. Đăng ký (lưu cookie vào cookies.txt)
curl -i -c cookies.txt -X POST http://localhost:8080/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@example.com","password":"StrongPassword123!","fullName":"Dev User"}'

# 2. Lấy thông tin user hiện tại
curl -i -b cookies.txt http://localhost:8080/api/v1/auth/me

# 3. Xoay vòng token
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:8080/api/v1/auth/refresh

# 4. Đăng xuất
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:8080/api/v1/auth/logout
```
