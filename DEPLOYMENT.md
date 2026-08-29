# Cloud & Container Deployment Guide for SIEM Assistant

This guide provides step-by-step instructions to deploy the **SIEM AI Assistant** to cloud hosting platforms or container runtimes.

---

## Recommended Architecture

- **Frontend**: Next.js 16 app deployed on **Vercel**.
- **Backend**: FastAPI app deployed on **Render** (or **Railway** / **Fly.io** / **AWS App Runner**).

---

## Step 1: Deploy Backend (FastAPI) to Render / Railway

### Option A: Deploy on Render (Free / Web Service)
1. Push your latest code to GitHub:
   ```bash
   git add .
   git commit -m "Add deployment files"
   git push origin trail
   ```
2. Log in to [Render Dashboard](https://dashboard.render.com/).
3. Click **New +** -> **Web Service**.
4. Connect your GitHub repository.
5. Set the settings:
   - **Root Directory**: `backend`
   - **Environment**: `Python 3` (or `Docker`)
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
6. Add **Environment Variables**:
   - `ENVIRONMENT`: `production`
   - `BACKEND_CORS_ORIGINS`: `["https://<your-vercel-app>.vercel.app","http://localhost:3000"]`
7. Click **Create Web Service**. Copy the service URL (e.g., `https://siem-backend.onrender.com`).

### Option B: Deploy with Docker on Railway / Fly.io / AWS
- Build context directory: `./backend`
- Dockerfile path: `./backend/Dockerfile`
- Expose port `$PORT`.

---

## Step 2: Deploy Frontend (Next.js) to Vercel

1. Log in to [Vercel](https://vercel.com/).
2. Click **Add New...** -> **Project**.
3. Import your GitHub repository.
4. Set **Root Directory**: Edit to `frontend`.
5. Expand **Environment Variables** and add:
   - `NEXT_PUBLIC_API_URL`: `https://<your-backend-url>.onrender.com` (use your deployed backend URL from Step 1)
6. Click **Deploy**.
7. Once deployed, copy your frontend domain (e.g., `https://siem-assistant-frontend.vercel.app`).

---

## Step 3: Update CORS Settings in Backend

Go back to your Backend service (Render / Railway) Environment Variables and update `BACKEND_CORS_ORIGINS` to include your Vercel frontend URL:
```json
["https://siem-assistant-frontend.vercel.app", "http://localhost:3000"]
```
Save and trigger a redeploy on Render/Railway.

---

## Alternative: Deploy Locally / On Server using Docker Compose

If you want to deploy locally or on a VPS (EC2, DigitalOcean droplet):

```bash
# In project root
docker-compose up --build -d
```
- **Frontend**: `http://localhost:3000`
- **Backend API**: `http://localhost:8000`
- **Swagger Docs**: `http://localhost:8000/docs`
