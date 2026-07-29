package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

var db *sql.DB

type RedirectLink struct {
	ID             string    `json:"id"`
	DestinationURL string    `json:"destination_url"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}

type RedirectLog struct {
	ID        int       `json:"id"`
	LinkID    string    `json:"link_id"`
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
	Referer   string    `json:"referer"`
	Location  string    `json:"location"`
	Country   string    `json:"country"`
	City      string    `json:"city"`
	CreatedAt time.Time `json:"created_at"`
}

type CustomClaims struct {
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	jwt.RegisteredClaims
}

type GeoIPResponse struct {
	Status     string `json:"status"`
	Country    string `json:"country"`
	RegionName string `json:"regionName"`
	City       string `json:"city"`
}

func main() {
	_ = godotenv.Load()

	// Setup Database Connection
	connStr := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		os.Getenv("DB_HOST"), os.Getenv("DB_PORT"), os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"), os.Getenv("DB_NAME"))

	var err error
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatalf("Database connection failed: %v", err)
	}
	defer db.Close()

	if err = db.Ping(); err != nil {
		log.Fatalf("Database ping failed: %v", err)
	}

	r := mux.NewRouter()

	// 1. Redirect Endpoint
	r.HandleFunc("/r/{id}", handleRedirect).Methods("GET")

	// 2. Dashboard Endpoint
	r.HandleFunc("/dashboard", handleDashboardPage).Methods("GET")

	// REST API Endpoints for Dashboard
	r.HandleFunc("/api/links", apiGetLinks).Methods("GET")
	r.HandleFunc("/api/links", apiCreateLink).Methods("POST")
	r.HandleFunc("/api/links/{id}", apiUpdateLink).Methods("PUT")
	r.HandleFunc("/api/links/{id}", apiDeleteLink).Methods("DELETE")

	r.HandleFunc("/api/logs", apiGetLogs).Methods("GET")
	r.HandleFunc("/api/logs", apiDeleteAllLogs).Methods("DELETE")
	r.HandleFunc("/api/logs/{id}", apiDeleteLog).Methods("DELETE")

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	fmt.Printf("🚀 Server running on http://localhost:%s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, r))
}

// ==========================================
// REDIRECT HANDLER & ASYNC LOGGING + GEOIP
// ==========================================

func handleRedirect(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	var destURL, status string
	err := db.QueryRow("SELECT destination_url, status FROM redirect_link WHERE id = $1", id).Scan(&destURL, &status)

	if err == sql.ErrNoRows {
		renderStatusPage(w, "URL is not valid", "The requested short link does not exist.", false, "")
		return
	} else if err != nil {
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}

	// Non-blocking asynchronous logging with GeoIP resolution
	ip := getClientIP(r)
	ua := r.UserAgent()
	ref := r.Referer()

	go func(linkID, ipAddr, userAgent, referer string) {
		location, country, city := getIPLocation(ipAddr)
		_, _ = db.Exec(
			"INSERT INTO redirects_logs (link_id, ip_address, user_agent, referer, location, country, city) VALUES ($1, $2, $3, $4, $5, $6, $7)",
			linkID, ipAddr, userAgent, referer, location, country, city,
		)
	}(id, ip, ua, ref)

	// Status conditions
	switch status {
	case "active":
		http.Redirect(w, r, destURL, http.StatusFound)
	case "working":
		renderStatusPage(w, "Working on site", "we are working on this site", true, destURL)
	case "close":
		renderStatusPage(w, "Site Unavailable", "this site is not available at the movement. please refresh later.", false, "")
	default:
		renderStatusPage(w, "URL is not valid", "Invalid status configuration.", false, "")
	}
}

func getClientIP(r *http.Request) string {
	ip := r.Header.Get("X-Forwarded-For")
	if ip == "" {
		ip = r.Header.Get("X-Real-IP")
	}
	if ip == "" {
		ip = r.RemoteAddr
	}
	parts := strings.Split(ip, ",")
	clientIP := strings.TrimSpace(parts[0])

	if strings.Contains(clientIP, ":") && !strings.Contains(clientIP, "]") {
		ipParts := strings.Split(clientIP, ":")
		clientIP = ipParts[0]
	}
	return clientIP
}

func getIPLocation(ip string) (location, country, city string) {
	if ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") {
		return "Localhost / Internal Network", "Local", "Localhost"
	}

	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://ip-api.com/json/%s", ip))
	if err != nil {
		return "Unknown Location", "Unknown", "Unknown"
	}
	defer resp.Body.Close()

	var geo GeoIPResponse
	if err := json.NewDecoder(resp.Body).Decode(&geo); err != nil || geo.Status != "success" {
		return "Unknown Location", "Unknown", "Unknown"
	}

	locParts := []string{}
	if geo.City != "" {
		locParts = append(locParts, geo.City)
	}
	if geo.RegionName != "" {
		locParts = append(locParts, geo.RegionName)
	}
	if geo.Country != "" {
		locParts = append(locParts, geo.Country)
	}

	locationStr := strings.Join(locParts, ", ")
	if locationStr == "" {
		locationStr = "Unknown Location"
	}

	return locationStr, geo.Country, geo.City
}

// ==========================================
// AUTHENTICATION & AUTHORIZATION
// ==========================================

func getAuthenticatedUser(r *http.Request) (*CustomClaims, error) {
	var tokenStr string

	cookie, err := r.Cookie("token")
	if err == nil {
		tokenStr = cookie.Value
	}

	if tokenStr == "" {
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenStr = strings.TrimPrefix(authHeader, "Bearer ")
		}
	}

	if tokenStr == "" {
		return nil, fmt.Errorf("unauthorized")
	}

	claims := &CustomClaims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		return []byte(os.Getenv("JWT_SECRET")), nil
	})

	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}

	return claims, nil
}

func isAdmin(email string) bool {
	var role string
	err := db.QueryRow("SELECT role FROM role WHERE email = $1", email).Scan(&role)
	return err == nil && role == "admin"
}

// ==========================================
// MICROSOFT FLUENT UI PUBLIC PAGES
// ==========================================

func renderStatusPage(w http.ResponseWriter, title, msg string, showButton bool, destURL string) {
	tmpl := `
	<!DOCTYPE html>
	<html>
	<head>
		<meta charset="UTF-8">
		<meta name="viewport" content="width=device-width, initial-scale=1.0">
		<title>{{.Title}}</title>
		<style>
			* { box-sizing: border-box; margin: 0; padding: 0; }
			body {
				font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
				background-color: #f3f2f1;
				color: #323130;
				display: flex;
				align-items: center;
				justify-content: center;
				min-height: 100vh;
				padding: 20px;
			}
			.box {
				background: #ffffff;
				border: 1px solid #e1dfdd;
				border-radius: 4px;
				padding: 32px;
				max-width: 420px;
				width: 100%;
				box-shadow: 0 1.6px 3.6px 0 rgba(0,0,0,0.132), 0 0.3px 0.9px 0 rgba(0,0,0,0.108);
			}
			h1 { font-size: 20px; font-weight: 600; color: #201f1e; margin-bottom: 12px; }
			p { font-size: 14px; color: #605e5c; line-height: 1.5; margin-bottom: 24px; }
			.btn {
				display: inline-block;
				background-color: #0078d4;
				color: #ffffff;
				text-decoration: none;
				font-size: 14px;
				font-weight: 600;
				padding: 8px 16px;
				border-radius: 2px;
				border: none;
				cursor: pointer;
			}
			.btn:hover { background-color: #005a9e; }
		</style>
	</head>
	<body>
		<div class="box">
			<h1>{{.Title}}</h1>
			<p>{{.Message}}</p>
			{{if .ShowButton}}
				<a href="{{.DestURL}}" class="btn">continue to see {{.DestURL}}</a>
			{{end}}
		</div>
	</body>
	</html>`

	t, _ := template.New("status").Parse(tmpl)
	w.Header().Set("Content-Type", "text/html")
	t.Execute(w, struct {
		Title, Message, DestURL string
		ShowButton              bool
	}{title, msg, destURL, showButton})
}

func handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	claims, err := getAuthenticatedUser(r)

	if err != nil {
		renderMessagePage(w, "Sign in required", "Please sign in to access the administrator dashboard.",
			fmt.Sprintf(`<a href="%s" class="btn">Login</a>`, os.Getenv("LOGIN_URL")))
		return
	}

	if !isAdmin(claims.Email) {
		renderMessagePage(w, "Access Denied", "you can not access this page.", "")
		return
	}

	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(dashboardHTML))
}

func renderMessagePage(w http.ResponseWriter, title, desc, actionHTML string) {
	tmpl := `
	<!DOCTYPE html>
	<html>
	<head>
		<meta charset="UTF-8">
		<meta name="viewport" content="width=device-width, initial-scale=1.0">
		<title>{{.Title}}</title>
		<style>
			* { box-sizing: border-box; margin: 0; padding: 0; }
			body {
				font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
				background-color: #f3f2f1;
				color: #323130;
				display: flex;
				align-items: center;
				justify-content: center;
				min-height: 100vh;
				padding: 20px;
			}
			.box {
				background: #ffffff;
				border: 1px solid #e1dfdd;
				border-radius: 4px;
				padding: 32px;
				max-width: 420px;
				width: 100%;
				box-shadow: 0 1.6px 3.6px 0 rgba(0,0,0,0.132), 0 0.3px 0.9px 0 rgba(0,0,0,0.108);
			}
			h2 { font-size: 20px; font-weight: 600; color: #201f1e; margin-bottom: 12px; }
			p { font-size: 14px; color: #605e5c; line-height: 1.5; margin-bottom: 20px; }
			.btn {
				display: inline-block;
				background-color: #0078d4;
				color: #ffffff;
				text-decoration: none;
				font-size: 14px;
				font-weight: 600;
				padding: 8px 16px;
				border-radius: 2px;
			}
			.btn:hover { background-color: #005a9e; }
		</style>
	</head>
	<body>
		<div class="box">
			<h2>{{.Title}}</h2>
			<p>{{.Desc}}</p>
			<div>{{.ActionHTML | safeHTML}}</div>
		</div>
	</body>
	</html>`

	t, _ := template.New("msg").Funcs(template.FuncMap{
		"safeHTML": func(s string) template.HTML { return template.HTML(s) },
	}).Parse(tmpl)

	w.Header().Set("Content-Type", "text/html")
	t.Execute(w, struct{ Title, Desc, ActionHTML string }{title, desc, actionHTML})
}

// ==========================================
// REST API ENDPOINTS FOR DASHBOARD
// ==========================================

func checkAdminAPI(w http.ResponseWriter, r *http.Request) bool {
	claims, err := getAuthenticatedUser(r)
	if err != nil || !isAdmin(claims.Email) {
		http.Error(w, `{"error": "Unauthorized access"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func apiGetLinks(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	rows, err := db.Query("SELECT id, destination_url, status, created_at FROM redirect_link ORDER BY created_at DESC")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	links := []RedirectLink{}
	for rows.Next() {
		var l RedirectLink
		rows.Scan(&l.ID, &l.DestinationURL, &l.Status, &l.CreatedAt)
		links = append(links, l)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(links)
}

func apiCreateLink(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	var l RedirectLink
	if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	_, err := db.Exec("INSERT INTO redirect_link (id, destination_url, status) VALUES ($1, $2, $3)", l.ID, l.DestinationURL, l.Status)
	if err != nil {
		http.Error(w, "Link ID already exists or invalid payload", http.StatusBadRequest)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func apiUpdateLink(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	id := mux.Vars(r)["id"]
	var l RedirectLink
	if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	_, err := db.Exec("UPDATE redirect_link SET destination_url=$1, status=$2 WHERE id=$3", l.DestinationURL, l.Status, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func apiDeleteLink(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	id := mux.Vars(r)["id"]
	_, err := db.Exec("DELETE FROM redirect_link WHERE id=$1", id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func apiGetLogs(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	rows, err := db.Query("SELECT id, link_id, ip_address, user_agent, referer, COALESCE(location, ''), COALESCE(country, ''), COALESCE(city, ''), created_at FROM redirects_logs ORDER BY created_at DESC LIMIT 200")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	logs := []RedirectLog{}
	for rows.Next() {
		var l RedirectLog
		rows.Scan(&l.ID, &l.LinkID, &l.IPAddress, &l.UserAgent, &l.Referer, &l.Location, &l.Country, &l.City, &l.CreatedAt)
		logs = append(logs, l)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(logs)
}

func apiDeleteLog(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	id := mux.Vars(r)["id"]
	_, err := db.Exec("DELETE FROM redirects_logs WHERE id=$1", id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func apiDeleteAllLogs(w http.ResponseWriter, r *http.Request) {
	if !checkAdminAPI(w, r) {
		return
	}

	_, err := db.Exec("DELETE FROM redirects_logs")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// ==========================================
// MICROSOFT FLUENT UI DASHBOARD HTML
// ==========================================

const dashboardHTML = `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Redirect Admin</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
            background-color: #f3f2f1;
            color: #323130;
        }
        .navbar {
            background-color: #ffffff;
            border-bottom: 1px solid #e1dfdd;
            padding: 0 32px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            height: 48px;
        }
        .navbar h1 {
            font-size: 16px;
            font-weight: 600;
            color: #0078d4;
        }
        .nav-tabs {
            display: flex;
            height: 100%;
        }
        .tab-btn {
            background: none;
            border: none;
            padding: 0 16px;
            font-size: 14px;
            font-weight: 600;
            color: #605e5c;
            cursor: pointer;
            border-bottom: 2px solid transparent;
            height: 100%;
        }
        .tab-btn.active {
            color: #0078d4;
            border-bottom-color: #0078d4;
        }
        .container {
            max-width: 1080px;
            margin: 32px auto;
            padding: 0 16px;
        }
        .card {
            background: #ffffff;
            border: 1px solid #e1dfdd;
            border-radius: 4px;
            padding: 20px 24px;
            margin-bottom: 24px;
            box-shadow: 0 1.6px 3.6px 0 rgba(0,0,0,0.132), 0 0.3px 0.9px 0 rgba(0,0,0,0.108);
        }
        .toolbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 16px;
            background-color: #faf9f8;
            border-bottom: 1px solid #e1dfdd;
            gap: 12px;
        }
        .search-input {
            width: 100%;
            max-width: 320px;
        }
        .form-row {
            display: grid;
            grid-template-columns: 1fr 2fr 1fr auto auto;
            gap: 12px;
            align-items: end;
        }
        .field-group {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }
        label {
            font-size: 12px;
            font-weight: 600;
            color: #605e5c;
        }
        input, select {
            padding: 7px 10px;
            font-size: 14px;
            border: 1px solid #8a8886;
            border-radius: 2px;
            outline: none;
            font-family: inherit;
        }
        input:focus, select:focus {
            border-color: #0078d4;
        }
        input:disabled {
            background-color: #f3f2f1;
            color: #a19f9d;
            border-color: #c8c6c4;
        }
        .btn-primary {
            background-color: #0078d4;
            color: #ffffff;
            border: none;
            padding: 8px 16px;
            font-size: 14px;
            font-weight: 600;
            border-radius: 2px;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            height: 34px;
            white-space: nowrap;
        }
        .btn-primary:hover { background-color: #005a9e; }
        .btn-primary:disabled {
            background-color: #c8c6c4;
            cursor: not-allowed;
        }
        .btn-secondary {
            background-color: #ffffff;
            color: #323130;
            border: 1px solid #8a8886;
            padding: 8px 12px;
            font-size: 14px;
            border-radius: 2px;
            cursor: pointer;
            height: 34px;
        }
        .btn-secondary:hover { background-color: #f3f2f1; }
        .btn-action {
            background: none;
            border: none;
            color: #0078d4;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            padding: 2px 6px;
        }
        .btn-action:hover { text-decoration: underline; }
        .btn-delete {
            color: #a80000;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 14px;
        }
        th {
            text-align: left;
            padding: 10px 12px;
            background-color: #faf9f8;
            border-bottom: 1px solid #e1dfdd;
            color: #605e5c;
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        td {
            padding: 10px 12px;
            border-bottom: 1px solid #edebe9;
            color: #323130;
        }
        tr:hover { background-color: #faf9f8; }
        .badge {
            display: inline-block;
            padding: 2px 8px;
            font-size: 12px;
            font-weight: 600;
            border-radius: 2px;
        }
        .badge-active { background: #dff6dd; color: #107c41; }
        .badge-working { background: #fff4ce; color: #797775; }
        .badge-close { background: #fde7e9; color: #a80000; }
        .hidden { display: none !important; }

        /* Pure CSS Spinner */
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        .spinner {
            display: inline-block;
            width: 12px;
            height: 12px;
            border: 2px solid rgba(255,255,255,0.3);
            border-radius: 50%;
            border-top-color: #ffffff;
            animation: spin 0.8s linear infinite;
            margin-right: 6px;
        }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>Redirect Manager</h1>
        <div class="nav-tabs">
            <button id="tabLinks" onclick="switchTab('links')" class="tab-btn active">Links</button>
            <button id="tabLogs" onclick="switchTab('logs')" class="tab-btn">Redirect Logs</button>
        </div>
    </div>

    <div class="container">
        <!-- Links Tab -->
        <div id="viewLinks">
            <div class="card">
                <form id="linkForm" onsubmit="saveLink(event)" class="form-row">
                    <div class="field-group">
                        <label>ID (Slug)</label>
                        <input type="text" id="linkId" placeholder="e.g. abcd" required>
                    </div>
                    <div class="field-group">
                        <label>Destination URL</label>
                        <input type="url" id="linkUrl" placeholder="https://example.com" required>
                    </div>
                    <div class="field-group">
                        <label>Status</label>
                        <select id="linkStatus">
                            <option value="active">active</option>
                            <option value="working">working</option>
                            <option value="close">close</option>
                        </select>
                    </div>
                    <button type="submit" id="btnSubmit" class="btn-primary">
                        <span id="btnSpinner" class="spinner hidden"></span>
                        <span id="btnText">Add Link</span>
                    </button>
                    <button type="button" id="btnCancel" onclick="resetForm()" class="btn-secondary hidden">Cancel</button>
                </form>
            </div>

            <div class="card" style="padding: 0; overflow: hidden;">
                <div class="toolbar">
                    <input type="text" id="linkSearch" class="search-input" placeholder="Search redirect links..." oninput="filterLinks()">
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Destination</th>
                            <th>Status</th>
                            <th style="text-align: right;">Actions</th>
                        </tr>
                    </thead>
                    <tbody id="linksTable"></tbody>
                </table>
            </div>
        </div>

        <!-- Logs Tab -->
        <div id="viewLogs" class="hidden">
            <div class="card" style="padding: 0; overflow: hidden;">
                <div class="toolbar">
                    <input type="text" id="logSearch" class="search-input" placeholder="Search logs (IP, ID, location, user-agent)..." oninput="filterLogs()">
                    <button onclick="clearAllLogs()" class="btn-action btn-delete">Clear All Logs</button>
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>Link ID</th>
                            <th>IP Address</th>
                            <th>Location</th>
                            <th>User Agent</th>
                            <th style="text-align: right;">Actions</th>
                        </tr>
                    </thead>
                    <tbody id="logsTable"></tbody>
                </table>
            </div>
        </div>
    </div>

    <script>
        let isEditing = false;
        let allLinks = [];
        let allLogs = [];

        function switchTab(tab) {
            document.getElementById('viewLinks').classList.toggle('hidden', tab !== 'links');
            document.getElementById('viewLogs').classList.toggle('hidden', tab !== 'logs');
            document.getElementById('tabLinks').className = tab === 'links' ? 'tab-btn active' : 'tab-btn';
            document.getElementById('tabLogs').className = tab === 'logs' ? 'tab-btn active' : 'tab-btn';
            if (tab === 'logs') loadLogs();
        }

        async function loadLinks() {
            const res = await fetch('/api/links');
            allLinks = await res.json() || [];
            filterLinks();
        }

        function filterLinks() {
            const query = (document.getElementById('linkSearch').value || '').toLowerCase();
            const filtered = allLinks.filter(l => 
                l.id.toLowerCase().includes(query) ||
                l.destination_url.toLowerCase().includes(query) ||
                l.status.toLowerCase().includes(query)
            );
            renderLinks(filtered);
        }

        function renderLinks(links) {
            let html = '';
            links.forEach(l => {
                let badgeClass = 'badge-close';
                if (l.status === 'active') badgeClass = 'badge-active';
                if (l.status === 'working') badgeClass = 'badge-working';

                html += '<tr>' +
                    '<td><b>/r/' + l.id + '</b></td>' +
                    '<td>' + l.destination_url + '</td>' +
                    '<td><span class="badge ' + badgeClass + '">' + l.status + '</span></td>' +
                    '<td style="text-align: right;">' +
                    '<button onclick="startEdit(\'' + l.id + '\')" class="btn-action">Edit</button>' +
                    '<button onclick="deleteLink(\'' + l.id + '\')" class="btn-action btn-delete">Delete</button>' +
                    '</td>' +
                    '</tr>';
            });
            document.getElementById('linksTable').innerHTML = html || '<tr><td colspan="4" style="text-align:center; color:#605e5c;">No matching links found</td></tr>';
        }

        function startEdit(id) {
            const link = allLinks.find(item => item.id === id);
            if (!link) return;

            isEditing = true;
            document.getElementById('linkId').value = link.id;
            document.getElementById('linkId').disabled = true;
            document.getElementById('linkUrl').value = link.destination_url;
            document.getElementById('linkStatus').value = link.status;

            document.getElementById('btnText').innerText = 'Update Link';
            document.getElementById('btnCancel').classList.remove('hidden');
        }

        function resetForm() {
            isEditing = false;
            document.getElementById('linkId').value = '';
            document.getElementById('linkId').disabled = false;
            document.getElementById('linkUrl').value = '';
            document.getElementById('linkStatus').value = 'active';

            document.getElementById('btnText').innerText = 'Add Link';
            document.getElementById('btnCancel').classList.add('hidden');
        }

        async function saveLink(e) {
            e.preventDefault();
            const id = document.getElementById('linkId').value;
            const destination_url = document.getElementById('linkUrl').value;
            const status = document.getElementById('linkStatus').value;

            const btnSubmit = document.getElementById('btnSubmit');
            const btnSpinner = document.getElementById('btnSpinner');

            btnSubmit.disabled = true;
            btnSpinner.classList.remove('hidden');

            try {
                const url = isEditing ? '/api/links/' + id : '/api/links';
                const method = isEditing ? 'PUT' : 'POST';

                await fetch(url, {
                    method: method,
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id, destination_url, status })
                });

                resetForm();
                await loadLinks();
            } finally {
                btnSubmit.disabled = false;
                btnSpinner.classList.add('hidden');
            }
        }

        async function deleteLink(id) {
            if (!confirm('Delete this redirect link?')) return;
            await fetch('/api/links/' + id, { method: 'DELETE' });
            loadLinks();
        }

        async function loadLogs() {
            const res = await fetch('/api/logs');
            allLogs = await res.json() || [];
            filterLogs();
        }

        function filterLogs() {
            const query = (document.getElementById('logSearch').value || '').toLowerCase();
            const filtered = allLogs.filter(l => 
                l.link_id.toLowerCase().includes(query) ||
                l.ip_address.toLowerCase().includes(query) ||
                (l.location || '').toLowerCase().includes(query) ||
                l.user_agent.toLowerCase().includes(query)
            );
            renderLogs(filtered);
        }

        function renderLogs(logs) {
            let html = '';
            logs.forEach(l => {
                html += '<tr>' +
                    '<td>' + new Date(l.created_at).toLocaleString() + '</td>' +
                    '<td><b>' + l.link_id + '</b></td>' +
                    '<td>' + l.ip_address + '</td>' +
                    '<td>' + (l.location || 'Unknown') + '</td>' +
                    '<td>' + l.user_agent + '</td>' +
                    '<td style="text-align: right;">' +
                    '<button onclick="deleteLog(' + l.id + ')" class="btn-action btn-delete">Delete</button>' +
                    '</td>' +
                    '</tr>';
            });
            document.getElementById('logsTable').innerHTML = html || '<tr><td colspan="6" style="text-align:center; color:#605e5c;">No matching logs found</td></tr>';
        }

        async function deleteLog(id) {
            if (!confirm('Delete this log record?')) return;
            await fetch('/api/logs/' + id, { method: 'DELETE' });
            loadLogs();
        }

        async function clearAllLogs() {
            if (!confirm('Are you sure you want to clear ALL redirect logs?')) return;
            await fetch('/api/logs', { method: 'DELETE' });
            loadLogs();
        }

        loadLinks();
    </script>
</body>
</html>
`