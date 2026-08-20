# OpenAEV × Wazuh Detection Evaluator Web

## Chạy trực tiếp

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env   # Windows
# cp .env.example .env   # Linux
python app.py
```

Mở `http://localhost:5000`.

## Docker

```bash
cp .env.example .env
docker compose up --build
```

## Đầu vào

- OpenAEV JSON: mỗi nhiệm vụ nên có `technique`, `title`, `command`, `attack_type`.
- Wazuh JSON: hỗ trợ mảng alerts, object có `alerts`, `data`, hoặc Elasticsearch `hits.hits`.

## Chức năng

- Rule-based correlation từ bộ xử lý có sẵn.
- Gemini tùy chọn qua `GEMINI_API_KEY`.
- Điểm theo behavior, MITRE, artifact và severity.
- Ánh xạ cấp độ 1–5 sang MITRE baseline.
- Ánh xạ kỹ thuật sang nhóm kiểm soát VN Level, NIST CSF 2.0, ISO 27001:2022 và CIS Controls v8.
- Dashboard, biểu đồ, tải JSON/Markdown, in thành PDF.

Có dữ liệu mẫu trong thư mục `data/`.
