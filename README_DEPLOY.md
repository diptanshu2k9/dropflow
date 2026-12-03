# DropFlow — Deployment Instructions (Wasmer Edge)

## Files included
- `config.py` — Security constants, rate limits, CSP headers
- `main.py` — FastAPI backend with WebSocket signaling + REST API
- `index.html` — Frontend SPA (WebRTC, QR codes, ZIP downloads, watermark)
- `requirements.txt` — Python dependencies

## Deploy to Wasmer (free)

1. Go to https://wasmer.io/new
2. Choose **"Upload your project"**
3. Drag and drop this ZIP file (or the folder it came from)
4. Wait for the build to finish
5. Your app will be live at `https://<your-app>.wasmer.app/` with real HTTPS

## Environment variables (optional but recommended)
Add these in the Wasmer dashboard after deploy:

| Variable | Example value |
|----------|---------------|
| `DROPFLOW_SECRET_KEY` | any random 32+ char string |
| `DROPFLOW_PORT` | `8000` |

## How it works
DropFlow is a peer-to-peer file transfer app. The server only relays WebRTC signaling — **your files never touch Wasmer's storage**. Open the URL on two devices (phone + laptop) on the same network to transfer instantly. Pair via 6-digit code or join a 5-letter room for cross-network transfers.

Watermark: "Made by DK, JK & SS"

## Local development (optional)
```bash
pip install -r requirements.txt
python main.py
# Open https://localhost:8000 (dev cert included, browser warning expected)
```
