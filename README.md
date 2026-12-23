# LogiTrack – backend + Android app

## 1. Run the backend (Node 20+)
    npm install
    ADMIN_USER=admin ADMIN_PASSWORD='choose-a-strong-one' npm start      # or omit ADMIN_PASSWORD: a random one is printed on first start
Open http://localhost:3000 (the web version is served from /public).

Environment variables: PORT, DATA_DIR (where databases live – back this folder up), JWT_SECRET (optional; auto-generated and stored in DATA_DIR), CORS_ORIGINS.

Security built in: bcrypt password hashes (cost 12), JWT (8h expiry), login rate limit (10 tries / 15 min / IP), Helmet headers,
parameterised SQL only, input length limits, server-side duplicate checks, firm login blocked when payment is Pending or the
subscription period has expired, and each firm's data in its own SQLite file (data/firm_<firmId>.db) reachable only with that firm's token.

## 2. Deploy
Use any VPS / Render / Railway / Fly.io with a persistent disk. Put it behind HTTPS (Caddy, Nginx or the host's TLS). Never run the APK against plain http.

## 3. Build the APK on GitHub (no Android Studio needed)
1. Create a GitHub repository and upload everything in this folder (keep the `.github` folder).
2. (Optional) Settings > Secrets and variables > Actions > Variables > New variable `SERVER_URL` = `https://your-server.com`, so the app opens already pointed at your server.
3. Open the Actions tab > Build Android APK > Run workflow. After ~5-8 minutes download `LogiTrack-apk` from the run page, unzip, install `app-debug.apk` on your phone.

## 4. Build the APK in Android Studio instead
1. Install Android Studio. 2. `cd android-app && npm install && npm run sync && npm run open`
3. In Android Studio: Build > Build Bundle(s)/APK(s) > Build APK(s) (debug), or Build > Generate Signed Bundle/APK for release.
4. On first launch type your server address (https://your-server) at the bottom of the home screen.
After changing public/index.html run `npm run sync` again.

## Customer accounts
Customers register themselves in the app (Firm ID + name + phone + password) or the firm creates them under "New User Registration".
They log in with Firm ID + phone + password, can view their own bookings, and update name, email, address and password.
