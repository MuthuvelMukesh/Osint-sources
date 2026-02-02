# 🔍 OSINT Sources Toolkit

A comprehensive web-based Open Source Intelligence (OSINT) platform for gathering and analyzing publicly available information.

## ✨ Features

- **Email Intelligence**: Validate emails, check domains, and search for data breaches
- **Domain Intelligence**: WHOIS lookup, DNS records, subdomain enumeration
- **Social Media Intelligence**: Profile discovery across major platforms
- **IP Intelligence**: Geolocation, reverse DNS, network information
- **Username Search**: Search usernames across 15+ platforms
- **Modern Web UI**: Beautiful, responsive interface with real-time results

## 🚀 Quick Deploy

### Deploy to Render (Free)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy)

1. Click the button above
2. Connect your GitHub repository
3. The service will automatically deploy

### Deploy to Railway (Free)
[![Deploy on Railway](https://railway.app/button.svg)](https://railway.app/new/template)

1. Click the button above
2. Connect your GitHub repository
3. Environment variables are optional

### Deploy to Replit
1. Import this repository to Replit
2. Click "Run" - that's it!

## 💻 Local Development

### Installation

```bash
# Clone the repository
git clone <your-repo-url>
cd Osint-sources

# Install dependencies
pip install -r requirements.txt

# Copy config template
cp config.template.json config.json

# Run the application
python app.py
```

Visit `http://localhost:8000` in your browser.

### Using CLI Tools

You can also use the command-line tools directly:

```bash
# Email Intelligence
python tools/email_osint.py --email target@example.com

# Domain Intelligence
python tools/domain_osint.py --domain example.com

# Username Search
python tools/username_search.py --username targetuser

# IP Intelligence
python tools/ip_osint.py --ip 8.8.8.8

# Social Media
python tools/social_osint.py --username targetuser
```

## 🔧 Configuration

Edit `config.json` to add API keys for enhanced features:

```json
{
  "api_keys": {
    "shodan": "YOUR_SHODAN_API_KEY",
    "virustotal": "YOUR_VIRUSTOTAL_API_KEY",
    "hunter_io": "YOUR_HUNTER_IO_API_KEY",
    "haveibeenpwned": "YOUR_HIBP_API_KEY"
  }
}
```

**Note**: API keys are optional. Most features work without them.

## 🐳 Docker Deployment

```bash
# Build the image
docker build -t osint-sources .

# Run the container
docker run -p 8000:8000 osint-sources
```

## 📚 API Documentation

Once running, visit `/docs` for interactive API documentation (Swagger UI).

## 🛠️ Tech Stack

- **Backend**: FastAPI (Python)
- **Frontend**: Vanilla JavaScript, HTML5, CSS3
- **Deployment**: Docker, Render, Railway, or any Python hosting
- **APIs**: Multiple OSINT data sources

## Legal Disclaimer

⚠️ **Important**: This toolkit is for educational and legal security research purposes only. Always:
- Obtain proper authorization before testing
- Comply with local laws and regulations
- Respect privacy and terms of service
- Use responsibly and ethically

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT License - See LICENSE file for details
