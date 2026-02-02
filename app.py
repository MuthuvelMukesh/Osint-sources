from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
from typing import Optional
import json
import os

# Import OSINT tools
import sys
sys.path.append('tools')

from tools.email_osint import EmailOSINT
from tools.domain_osint import DomainOSINT
from tools.username_search import UsernameSearch
from tools.ip_osint import IPOSINT
from tools.social_osint import SocialOSINT

app = FastAPI(
    title="OSINT Sources API",
    description="Open Source Intelligence gathering toolkit",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load config
def load_config():
    try:
        with open('config.json', 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

config = load_config()

# Request models
class EmailRequest(BaseModel):
    email: str

class DomainRequest(BaseModel):
    domain: str

class UsernameRequest(BaseModel):
    username: str

class IPRequest(BaseModel):
    ip: str
    skip_portscan: bool = True

# Routes
@app.get("/", response_class=HTMLResponse)
async def read_root():
    with open("static/index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "version": "1.0.0"}

@app.post("/api/email")
async def scan_email(request: EmailRequest):
    try:
        osint = EmailOSINT(request.email, config)
        # Run checks without terminal output
        osint.validate_format()
        if osint.results["valid_format"]:
            osint.check_domain()
            osint.check_disposable()
            osint.check_haveibeenpwned()
            osint.search_social_profiles()
        return JSONResponse(content=osint.results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/domain")
async def scan_domain(request: DomainRequest):
    try:
        osint = DomainOSINT(request.domain, config)
        osint.get_whois()
        osint.get_dns_records()
        osint.enumerate_subdomains()
        osint.detect_web_technologies()
        return JSONResponse(content=osint.results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/username")
async def search_username(request: UsernameRequest):
    try:
        searcher = UsernameSearch(request.username, config)
        # Run search silently
        found = []
        not_found = []
        
        for platform in searcher.platforms[:15]:  # Limit to 15 platforms for faster response
            result = searcher.check_platform(platform)
            if result['status'] == 'found':
                found.append(result)
            elif result['status'] == 'not_found':
                not_found.append(result)
        
        searcher.results["platforms_found"] = found
        searcher.results["platforms_not_found"] = not_found
        searcher.results["total_checked"] = len(found) + len(not_found)
        
        return JSONResponse(content=searcher.results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/ip")
async def scan_ip(request: IPRequest):
    try:
        osint = IPOSINT(request.ip, config)
        osint.get_geolocation()
        osint.get_reverse_dns()
        if not request.skip_portscan:
            osint.check_common_ports()
        return JSONResponse(content=osint.results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/social")
async def scan_social(request: UsernameRequest):
    try:
        osint = SocialOSINT(request.username, config)
        osint.check_github()
        osint.check_twitter()
        osint.check_instagram()
        osint.check_reddit()
        return JSONResponse(content=osint.results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8001))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)
