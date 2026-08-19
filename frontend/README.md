# AI SOC Assistant — Frontend UI

React + Vite + Tailwind CSS frontend interface for the AI SOC Assistant platform.

## Features (Module 1)
- Modern SOC security operation center dark mode UI layout.
- Real-time backend API service status monitoring via `/health`.
- Centralized Axios service layer (`src/services/api.js`).
- Dynamic status indicators showing backend connectivity and database configuration state.

## Setup & Development

1. Install dependencies:
   ```bash
   npm install
   ```

2. Copy environment config:
   ```bash
   cp .env.example .env
   ```

3. Launch development server:
   ```bash
   npm run dev
   ```

4. Build for production:
   ```bash
   npm run build
   ```
