# HAA-Sec
## Kiến trúc phòng thủ an ninh mạng lai ứng dụng Trí tuệ nhân tạo

### 1. Giới thiệu

HAA-Sec (Hybrid AI-Assisted Security) là đề tài nghiên cứu về
việc kết hợp các kỹ thuật trí tuệ nhân tạo, hệ thống phát hiện
xâm nhập mạng và mô hình ngôn ngữ lớn (LLM) nhằm hỗ trợ
phân tích, phát hiện và ứng phó với các mối đe dọa an ninh mạng.

Nghiên cứu tập trung vào việc xây dựng kiến trúc phòng thủ
lai, kết hợp khả năng phát hiện dựa trên luật, học máy và
hỗ trợ phân tích bằng trí tuệ nhân tạo.

### 2. Mục tiêu nghiên cứu

- Nghiên cứu các phương pháp phát hiện xâm nhập mạng.
- Tìm hiểu khả năng ứng dụng Machine Learning trong phát hiện
  bất thường và nhận diện hành vi tấn công.
- Nghiên cứu khả năng hỗ trợ phân tích cảnh báo bằng LLM.
- Đề xuất kiến trúc phòng thủ lai HAA-Sec.
- Xây dựng môi trường thử nghiệm và đánh giá từng thành phần
  của kiến trúc.

### 3. Công nghệ sử dụng

- Kali Linux: môi trường nghiên cứu và thử nghiệm.
- Python 3.14: ngôn ngữ phát triển chính.
- Suricata 8.0.8: hệ thống phát hiện xâm nhập mạng (IDS).
- NumPy, Pandas: xử lý và phân tích dữ liệu.
- Scikit-learn: xây dựng mô hình học máy.
- Matplotlib: trực quan hóa dữ liệu.
- Scapy: phân tích và thao tác gói tin trong môi trường lab.
- PyYAML: xử lý cấu hình YAML.
- Pytest: kiểm thử chương trình.

### 4. Cấu trúc dự án

- configs/: lưu trữ các tệp cấu hình công cụ bảo mật.
- data/: lưu trữ dữ liệu nghiên cứu và dữ liệu đã xử lý.
- docs/: tài liệu nghiên cứu và tài liệu kỹ thuật.
- logs/: lưu trữ nhật ký hệ thống và cảnh báo.
- notebooks/: các thử nghiệm và phân tích bằng Jupyter Notebook.
- scripts/: các tập lệnh hỗ trợ.
- src/: mã nguồn chính của HAA-Sec.
- tests/: mã nguồn kiểm thử.

### 5. Môi trường triển khai ban đầu

Môi trường nghiên cứu hiện tại được thiết lập trên máy ảo
Kali Linux chạy bằng Oracle VirtualBox.

Các thành phần đã được cài đặt và kiểm tra ban đầu:

- Python 3.14.10.
- Môi trường Python ảo (.venv).
- Các thư viện xử lý dữ liệu và học máy nền tảng.
- Suricata 8.0.8.
- Tệp cấu hình Suricata đã vượt qua bước kiểm tra cú pháp
  và nạp cấu hình.

Lưu ý: Suricata đã được cài đặt và kiểm tra cấu hình thành công.
Dịch vụ giám sát chưa được xác nhận đang hoạt động liên tục.

### 6. Tiến độ nghiên cứu

Dự án đang trong giai đoạn xây dựng môi trường triển khai
và phát triển các thành phần ban đầu.

Các công việc tiếp theo:

- Tích hợp Suricata với chương trình Python.
- Thu thập và phân tích sự kiện an ninh mạng.
- Xây dựng thành phần xử lý dữ liệu.
- Nghiên cứu và thử nghiệm mô hình phát hiện bất thường.
- Nghiên cứu tích hợp LLM để hỗ trợ phân tích cảnh báo.
- Đánh giá hiệu quả và các giới hạn của kiến trúc HAA-Sec.

Chưa có kết quả đánh giá toàn diện cho toàn bộ kiến trúc HAA-Sec.

### 7. Phạm vi sử dụng

Mọi hoạt động thử nghiệm an ninh mạng trong dự án chỉ được
thực hiện trên hệ thống do người nghiên cứu sở hữu hoặc
được cấp quyền kiểm thử.

Dữ liệu, nhật ký và thông tin có khả năng chứa dữ liệu nhạy
cảm cần được kiểm tra, làm sạch trước khi chia sẻ hoặc công khai.

### 8. Trạng thái dự án

HAA-Sec đang được phát triển và hoàn thiện theo từng giai đoạn
nghiên cứu, triển khai và đánh giá thực nghiệm.
