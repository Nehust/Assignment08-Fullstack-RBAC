# Assignment 08 · Fullstack RBAC

Phạm Ngọc Tuyên · MSSV 20235455 · IT4409.

Ứng dụng bài tập quản lý người dùng và phân quyền. Backend: Express, MongoDB, Mongoose, JWT; frontend: React CDN và Axios.

Mã ban đầu được điều chỉnh từ [DuongAn15/Fullstack_RABC](https://github.com/DuongAn15/Fullstack_RABC). Lịch sử thay đổi và phần triển khai của Assignment 08 nằm trong repository này.

## Khởi chạy

1. Cài Node.js và dùng MongoDB Atlas hoặc MongoDB local dạng replica set (một node cũng được). Các thao tác giảm quyền của super-admin đang hoạt động dùng transaction để duy trì BR-04 khi có nhiều request đồng thời. Trong `backend`, sao chép `.env.example` thành `.env`, cấu hình `MONGODB_URI`, `JWT_SECRET` và `CORS_ORIGINS`.
2. Chạy `npm ci`, `npm run seed`, rồi `npm start` trong thư mục `backend`.
3. Phục vụ `frontend/` qua HTTP, ví dụ `python3 -m http.server 5500 --directory frontend`, rồi mở http://localhost:5500. Không mở bằng `file://`. Nếu đổi cổng hoặc origin, cập nhật `CORS_ORIGINS`. Frontend tự chọn API local khi chạy trên localhost/127.0.0.1, và dùng API online với các hostname khác.
4. Trên database local mới, bốn tài khoản là `tuyen.pn235455@sis.hust.edu.vn`, `manager@sis.hust.edu.vn`, `auditor@sis.hust.edu.vn` và `member@sis.hust.edu.vn`. Mật khẩu minh họa local là `Admin@2026`. Các thành viên nhóm còn dùng dữ liệu minh họa. Seed chỉ thêm người dùng chưa tồn tại.

## Chạy trên GitHub Pages và Render

1. Trên MongoDB Atlas, tạo database user cho ứng dụng và cấu hình Network Access cho nơi chạy Backend. Giữ chuỗi kết nối trong cấu hình riêng.
2. Trên Render, tạo Blueprint từ repo này và điền `MONGODB_URI`. File `render.yaml` đặt thư mục chạy là `backend`, khai báo `npm ci`, `npm start`, tạo JWT secret và cho phép origin `https://nehust.github.io`. Mở `/health` trên URL Render thực tế và kiểm tra JSON có `status` bằng `ok`.
3. Seed database online bằng danh sách riêng theo hướng dẫn cuối trang. Thêm bốn tài khoản dành cho giảng viên và dùng các tài khoản độc lập để chạy Postman.
4. Trong GitHub Settings → Pages, chọn GitHub Actions. Trong Settings → Secrets and variables → Actions → Variables, tạo biến repository `RBAC_API_BASE` bằng URL HTTPS thật của Backend có đuôi `/api/v1`. Chạy lại workflow **Deploy frontend to GitHub Pages** sau khi sửa biến. Khi workflow thành công, mở URL ở bước deploy và đăng nhập. Khi chưa có biến, trang hiển thị thông báo chờ cấu hình.

Danh mục quyền và vai trò hệ thống được seed lại theo ma trận đề bài. Không dùng secret hoặc mật khẩu minh họa cho môi trường thật. Các thư viện frontend tải từ CDN nên cần kết nối mạng khi mở trang.

## Kiểm thử

Import `postman_collection.json` vào Postman, cấu hình biến collection theo hướng dẫn trong mô tả collection. Các test thay đổi dữ liệu: dùng cơ sở dữ liệu thử nghiệm và chạy theo thứ tự. Cần chuẩn bị ảnh chụp ba vai trò thực tế để nộp.

Collection có thư mục **Chuẩn bị** để lấy token và ID. Trong Postman, đặt `baseUrl` (mặc định `http://localhost:3001/api/v1`) và các biến `adminEmail`, `adminPassword`, `managerEmail`, `managerPassword`, `auditorEmail`, `auditorPassword`, `memberEmail`, `memberPassword`. Đặt `customRoleCode` nếu vai trò tùy chỉnh đang được gán khác `tro-giang`. Chạy cả collection từ đầu trên database kiểm thử. T15 tạm thu hồi vai trò quản lý và khôi phục lại ở request kế tiếp. T17 xóa mềm người dùng thử nghiệm. Seed minh họa có một tài khoản trợ giảng mang vai trò `tro-giang`, dùng để chuẩn bị T21 và T22.

Để nạp danh sách thật, đặt `SEED_USERS_FILE` trỏ tới một file JSON riêng nằm ngoài repository. File chứa mảng đối tượng có `email`, `fullName`, `password`, `roleCodes`. Đặt người nộp bài với `roleCodes: ["super-admin"]` ở đầu mảng. Khi seed database online, chạy `NODE_ENV=production SEED_USERS_FILE=/duong-dan-rieng/users.json npm run seed` trong `backend/` với `MONGODB_URI` của database đó. Lệnh này chỉ thêm tài khoản chưa tồn tại và tránh dùng mật khẩu minh họa trong file dữ liệu thật.

### Kiểm tra kỹ thuật

- Chạy `npm run check` trong `backend/` để kiểm tra cú pháp.
- Để kiểm tra BR-04, đặt `RBAC_TEST_URI` trỏ vào một MongoDB replica set thử nghiệm tại 127.0.0.1 và chạy `npm run test:rbac`. Test dùng database tạm riêng.
- Nếu Render build xong nhưng thoát khi khởi động, kiểm tra biến `MONGODB_URI` và dải IP outbound được phép trên Atlas. Sau khi Backend hoạt động, kiểm tra `/health` rồi mở phiên đăng nhập từ GitHub Pages.
