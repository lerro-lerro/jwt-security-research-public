#!/usr/bin/env python3
"""
Extract browser authentication state using Playwright
This captures ALL cookies (including HTTP-only) and localStorage/sessionStorage
More reliable than document.cookie approach since it captures HTTP-only cookies
"""

import json
import sys
import asyncio
from pathlib import Path
from playwright.sync_api import sync_playwright
from urllib.parse import urlparse
from datetime import datetime

def extract_browser_state(url: str, output_path: str = None) -> dict:
    """
    Extract all browser state (cookies, localStorage, sessionStorage)
    
    Args:
        url: URL to extract state from (e.g., https://app.docker.com)
        output_path: Where to save the state file
    
    Returns:
        Storage state dict in Playwright format
    """
    
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        context = browser.new_context()
        page = context.new_page()
        
        try:
            print(f"\n🌐 Navigating to {url}...")
            page.goto(url)
            print(f"✓ Page loaded")
            
            # CRITICAL: Wait for user to log in
            print(f"\n" + "="*70)
            print(f"⏳ WAITING FOR LOGIN")
            print(f"="*70)
            print(f"\n📢 The browser window is now open at: {url}")
            print(f"\n👤 IMPORTANT: Please:")
            print(f"   1. Log in to Docker (if not already logged in)")
            print(f"   2. Wait for the page to fully load after login")
            print(f"   3. When ready, return to this terminal and press Enter\n")
            print(f"Press Enter when you've completed login and page is ready...")
            input()
            
            # Wait a bit for all JavaScript to load after login
            print(f"\n⏳ Waiting for page to settle...")
            page.wait_for_timeout(3000)
            
            # Check if authenticated by looking for typical auth indicators
            is_authenticated = page.evaluate("""
                () => {
                    // Check if we're logged in - look for user menu or no login button
                    const has_login_button = document.body.textContent.toLowerCase().includes('sign in') || 
                                             document.body.textContent.toLowerCase().includes('log in');
                    const has_user_menu = document.querySelector('[aria-label*="account"]') || 
                                          document.querySelector('[data-testid*="user"]');
                    return !has_login_button || !!has_user_menu;
                }
            """)
            
            if is_authenticated:
                print(f"✓ Authentication detected!")
            else:
                print(f"⚠️  Warning: Could not confirm authentication. Proceeding anyway...")
            
            print(f"\n✓ Extracting browser state...")
            
            # Get all cookies (including HTTP-only, since Playwright can access them)
            cookies = context.cookies()
            print(f"\n📦 Found {len(cookies)} total cookies:")
            for cookie in cookies[:5]:
                auth = "🔐 AUTH" if any(x in cookie['name'].lower() for x in ['auth', 'session', 'token', 'oauth']) else "   "
                print(f"  {auth} - {cookie['name']}: httpOnly={cookie.get('httpOnly', False)}")
            if len(cookies) > 5:
                print(f"  ... and {len(cookies) - 5} more")
            
            # Extract localStorage
            local_storage = page.evaluate("""
                () => {
                    const items = {};
                    for (let i = 0; i < localStorage.length; i++) {
                        const key = localStorage.key(i);
                        items[key] = localStorage.getItem(key);
                    }
                    return items;
                }
            """)
            print(f"💾 Found {len(local_storage)} localStorage entries")
            
            # Extract sessionStorage
            session_storage = page.evaluate("""
                () => {
                    const items = {};
                    for (let i = 0; i < sessionStorage.length; i++) {
                        const key = sessionStorage.key(i);
                        items[key] = sessionStorage.getItem(key);
                    }
                    return items;
                }
            """)
            print(f"💾 Found {len(session_storage)} sessionStorage entries")
            
            # Convert to Playwright StorageState format
            storage_state = {
                "cookies": cookies,
                "origins": [
                    {
                        "origin": page.url.split('//', 1)[0] + "//" + page.url.split('//', 1)[1].split('/')[0] if '//' in page.url else "https://" + urlparse(url).netloc,
                        "localStorage": [
                            {"name": k, "value": v} for k, v in local_storage.items()
                        ],
                        "sessionStorage": [
                            {"name": k, "value": v} for k, v in session_storage.items()
                        ]
                    }
                ]
            }
            
            # Validate auth cookies were captured
            auth_cookie_names = ['session', 'token', 'authorization', 'auth', 'oauth', 'did']
            found_auth = [c['name'] for c in cookies if any(name in c['name'].lower() for name in auth_cookie_names)]
            
            print(f"\n🔐 Authentication cookies found: {found_auth if found_auth else '⚠️  NONE'}")
            
            if not found_auth:
                print(f"\n⚠️  WARNING: No auth cookies found!")
                print(f"    You may not be logged in. Please verify:")
                print(f"    1. Are you seeing your username/account in Docker?")
                print(f"    2. If not, try logging out and back in")
            
            # Validate auth-like localStorage keys
            auth_key_names = ['token', 'auth_token', 'access_token', 'jwt', 'bearer']
            found_auth_keys = []
            for key in local_storage.keys():
                if any(name in key.lower() for name in auth_key_names):
                    found_auth_keys.append(key)
            
            print(f"🔐 Auth-related localStorage keys: {found_auth_keys if found_auth_keys else 'NONE'}")
            
            # Save to file
            if output_path:
                Path(output_path).parent.mkdir(parents=True, exist_ok=True)
                with open(output_path, 'w') as f:
                    json.dump(storage_state, f, indent=2)
                print(f"\n💾 Saved to: {output_path}")
                
                print(f"\n✅ State extraction complete!")
                print(f"   You can now close the browser window.")
            
            return storage_state
            
        except Exception as e:
            print(f"❌ Error: {e}")
            raise
        finally:
            context.close()
            browser.close()

if __name__ == "__main__":
    import os
    import sys
    
    # Default to Docker app domain
    url = sys.argv[1] if len(sys.argv) > 1 else "https://app.docker.com"
    output = sys.argv[2] if len(sys.argv) > 2 else f"local_storage_login_data/{url.split('://')[-1].replace('.', '_')}/state.json"
    skip_prompt = os.environ.get('SKIP_PROMPT', 'false').lower() == 'true'
    
    print(f"""
╔════════════════════════════════════════════════════════════╗
║  Playwright State Extraction Tool                         ║
║  Captures: Cookies (including HTTP-only), localStorage    ║
║  ✓ Includes cookie expiration times (CRITICAL!)           ║
╚════════════════════════════════════════════════════════════╝
""")
    print(f"URL: {url}")
    print(f"Output: {output}")
    print(f"\n⚠️  Browser window will open!")
    print(f"    1. Navigate to: {url}")
    print(f"    2. LOG IN if not already logged in")
    print(f"    3. Wait for page to fully load")
    print(f"    4. Return to terminal and press Enter")
    print(f"    5. Cookies will be captured and saved\n")
    print(f"⏱️  This captures cookies with their expiration times")
    print(f"    including HTTP-only cookies (the real auth cookies!)\n")
    
    if not skip_prompt and sys.stdin.isatty():
        input("Press Enter to continue...")
    else:
        print("Starting extraction...")
    
    extract_browser_state(url, output)
    print(f"\n✅ Complete! State.json is ready for crawler.")
