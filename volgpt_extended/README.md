# volGPT Extended (Windows-ready)

Bản này tái hiện pipeline volGPT và mở rộng theo hướng bạn đề xuất:
- Volatility 3 wrapper (`pslist`, `vadinfo`, `malfind`)
- JSON normalization
- LLM triage (mock hoặc API-compatible)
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

## 4) Dùng model API (OpenAI-compatible)

```powershell
$env:VOLGPT_PROVIDER="openai-compatible"
$env:VOLGPT_MODEL="gpt-4o-mini"
$env:VOLGPT_API_KEY="<your_key>"
$env:VOLGPT_BASE_URL="https://api.openai.com/v1"

volgpt triage --dump-id dump01 --input .\data\sample_collected.json --out .\data\report_openai.json
```

Bạn cũng có thể trỏ `VOLGPT_BASE_URL` sang gateway của Gemini/Claude nếu endpoint chat-completions tương thích.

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
