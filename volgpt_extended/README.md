# volGPT Extended (Windows-ready)

Bản này tái hiện pipeline volGPT và mở rộng theo hướng bạn đề xuất:
- Volatility 3 wrapper (`pslist`, `vadinfo`, `malfind`)
- JSON normalization
- LLM triage (mock hoặc Google AI Studio/Gemini)
- Evaluator: Accuracy/Precision/Recall/F1/Triage Efficiency
- Hallucination taxonomy: name/relationship/knowledge/cascade

## 1) Cài đặt

```powershell
cd .\volgpt_extended
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

## 2) Chạy demo ngay (không cần API key)

```powershell
cd .\volgpt_extended
$env:VOLGPT_PROVIDER="mock"
$env:VOLGPT_MODEL="rule-based-mock"
volgpt triage --dump-id sample --input .\data\sample_collected.json --out .\data\sample_report.json --ground-truth .\data\sample_ground_truth.json
volgpt evaluate --report .\data\sample_report.json --ground-truth .\data\sample_ground_truth.json
```

## 3) Tích hợp Volatility 3 thật

Giả sử bạn có `vol.py` trong thư mục Volatility3:

```powershell
cd .\volgpt_extended
python ..\volatility3\vol.py -f C:\mem\dump.mem -r json windows.pslist.PsList
```

Trong code hiện tại, `collect` dùng:
- Python executable: `python`
- Script: `vol.py`

Bạn có thể sửa trong `src/volgpt/config.py` hoặc đặt đúng working directory khi chạy.

## 4) Dùng model API (Google AI Studio / Gemini)

```powershell
$env:VOLGPT_PROVIDER="google-ai-studio"
$env:VOLGPT_MODEL="gemini-2.5-flash"
$env:VOLGPT_GOOGLE_API_KEY="<your_google_ai_studio_key>"
$env:VOLGPT_BASE_URL="https://generativelanguage.googleapis.com/v1beta"

volgpt triage --dump-id dump01 --input .\data\sample_collected.json --out .\data\report_gemini.json
```

Bạn lấy API key tại Google AI Studio rồi gán vào `VOLGPT_GOOGLE_API_KEY`.

## 5) Chạy test

```powershell
cd .\volgpt_extended
pytest -q
```

## 6) Cấu trúc dự án

- `src/volgpt/volatility_wrapper.py`: gọi Volatility 3
- `src/volgpt/formatter.py`: chuẩn hóa evidence
- `src/volgpt/llm_clients.py`: adapter LLM
- `src/volgpt/triage.py`: dựng triage report
- `src/volgpt/evaluator.py`: tính metric
- `src/volgpt/hallucination.py`: phân loại ảo giác
- `src/volgpt/cli.py`: CLI `collect/triage/evaluate`
- `data/`: dữ liệu mẫu
- `tests/`: smoke test

## 7) Lộ trình mở rộng đúng với đề xuất của bạn

- Thêm plugin: `windows.dlllist`, `windows.handles`, `windows.netscan`
- Thêm rubric chấm chất lượng giải thích
- Chạy multi-model + self-consistency 3 lần
- Bổ sung kiểm định McNemar khi so sánh model

## Cảnh báo an toàn

Chỉ chạy ransomware trong lab cô lập hoàn toàn (VM host-only/air-gapped). Không dùng máy thật hoặc mạng thật.
