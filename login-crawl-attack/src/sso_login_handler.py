#!/usr/bin/env python3
"""
sso_login_handler.py - Automated login handler using sso-monitor service.

Provides automated login capabilities for JWT crawling by leveraging sso-monitor's
login trace analysis to automatically perform login (assumes landscape analysis already done).

Supports multiple hosts from a single landscape analysis task.
"""

import logging
import time
from pathlib import Path
from typing import Optional, List, Dict
from playwright.sync_api import Page, BrowserContext, StorageState
from typing import cast, Any

# Import sso_monitor from the sso-monitor subdirectory
import sys
import os
from sso_monitor import SSOMonitor  # type: ignore


def _get_logger() -> logging.Logger:
    """Get logger instance."""
    return logging.getLogger("jwt_crawler")


class SSOLoginHandler:
    """
    Handles automated login using sso-monitor service.
    
    Workflow for single host:
    1. Run login trace analysis on landscape task ID to perform login
    2. Extract session storage from sso-monitor
    3. Apply session to Playwright context for authenticated browsing
    
    Workflow for multiple hosts:
    1. Run login trace analysis on landscape task ID
    2. Extract storage files grouped by host
    3. For each host: apply session, run crawl, save results
    
    Assumes landscape analysis has already been completed.
    """
    
    def __init__(
        self,
        server_addr: str = "127.0.0.1",
        admin_username: str = "admin",
        admin_password: str = "changeme",
        idp_username: Optional[str] = None,
        idp_password: Optional[str] = None,
    ):
        """
        Initialize SSOLoginHandler.
        
        Args:
            server_addr: Address of sso-monitor server (default: 127.0.0.1, uses port 8080)
            admin_username: Admin username for sso-monitor API
            admin_password: Admin password for sso-monitor API
            idp_username: IDP username for automated login (e.g., Google email)
            idp_password: IDP password for automated login
        """
        self._monitor = SSOMonitor(server_addr, admin_username, admin_password)
        self._idp_username = idp_username
        self._idp_password = idp_password
        self._logger = _get_logger()
    
    def run_login_trace_analysis(
        self,
        landscape_task_id: str,
        timeout: int = 900,
        reRunLoginTrace: bool = True,
    ) -> Optional[Dict[str, List[str]]]:
        """
        Run login trace analysis to perform automated login.
        
        Workflow when reRunLoginTrace=True:
        1. Fetch landscape task and extract domain
        2. Count existing login trace analyses for the domain
        3. Request new login trace analysis
        4. Wait until count increases by 1
        5. Extract and return storage files
        
        Workflow when reRunLoginTrace=False:
        1. Fetch landscape task and extract domain
        2. Query existing login traces (must exist or returns None)
        3. Extract storage files from existing traces
        4. Return results immediately
        
        Args:
            landscape_task_id: Task ID from a previously completed landscape analysis
            timeout: Max time to wait for login completion (seconds, default: 15 minutes)
            reRunLoginTrace: If True, create and run new login trace. If False, use existing traces only.
        
        Returns:
            Dict mapping host to list of storage file paths, or None if failed
            When reRunLoginTrace=False and no storage files exist, returns None
            Example: {
                "example.com": ["storage_file_1", "storage_file_2"],
                "api.example.com": ["storage_file_3"]
            }
        """
        try:
            if not landscape_task_id:
                self._logger.error("No landscape task ID provided")
                return None
            
            self._logger.info(f"Starting login trace analysis for landscape task {landscape_task_id}")
            
            # Fetch the landscape task to get the domain and check IDPs
            landscape_doc = None
            domain = None
            try:
                # Use sso_monitor's admin_query_db to fetch landscape task
                get_task = {
                    "task_config.task_id": landscape_task_id,
                }
                res = self._monitor.admin_query_db(
                    collection="landscape_analysis_tres",
                    method="find_one",
                    query=get_task,
                )
                landscape_doc = res.get("data")
                if landscape_doc:
                    domain = landscape_doc.get("domain")
                    self._logger.debug(f"Found landscape task with domain: {domain}")
                else:
                    self._logger.warning(f"Could not find landscape task {landscape_task_id}")
            except Exception as e:
                self._logger.warning(f"Could not fetch landscape task: {e}")
            
            # Check if landscape task has any recognized IDPs before attempting login trace
            if not landscape_doc:
                self._logger.error("Could not find or load landscape task - cannot proceed with login trace")
                return None
            
            recognized_idps = landscape_doc.get("landscape_analysis_result", {}).get("recognized_idps", [])
            if not recognized_idps:
                self._logger.warning(f"No SSO IDPs found for domain {domain} - cannot perform login trace")
                return None
            
            # Log found IDPs for debugging
            idp_names = [idp.get("idp_name") for idp in recognized_idps]
            self._logger.debug(f"Found IDPs: {idp_names}")
            
            # Check if Google is among the recognized IDPs (SSO-monitor only supports Google)
            has_google = any(idp.get("idp_name") == "GOOGLE" for idp in recognized_idps)
            if not has_google:
                self._logger.warning(f"Google IDP not found in recognized IDPs {idp_names} for domain {domain} - cannot perform login trace (SSO-monitor only supports Google)")
                return None
            
            self._logger.info(f"Found {len(recognized_idps)} recognized IDPs for login trace (Google detected)")
        
        
            # Count existing login trace analyses for this domain
            initial_count = 0
            
            # Get current count regardless of reRunLoginTrace flag
            try:
                count_query = {
                    "domain": domain,
                }
                count_res = self._monitor.admin_query_db(
                    collection="login_trace_analysis_tres",
                    method="count",
                    query=count_query,
                )
                initial_count = count_res.get("data", 0)
                self._logger.info(f"Found {initial_count} existing login trace analyses for domain {domain}")
            except Exception as e:
                self._logger.warning(f"Could not count existing login traces for {domain}: {e}")
                initial_count = 0
            
            # If not re-running login trace, check if any existing traces exist and return early
            if not reRunLoginTrace:
                if initial_count == 0:
                    self._logger.error(f"No existing login trace analyses found for domain {domain} and reRunLoginTrace=False - cannot proceed")
                    return None
                self._logger.info(f"Using existing {initial_count} login trace analyses for domain {domain} (reRunLoginTrace=False)")
                expected_count = initial_count
            else:
                # Create login trace task
                try:
                    result = self._monitor.create_task(
                        type="login_trace",
                        target=landscape_task_id,
                        idp_username=self._idp_username,
                        idp_password=self._idp_password,
                    )
                    self._logger.debug(f"create_task result: {result}")
                    
                    # Check if creation was successful
                    if not isinstance(result, dict) or not result.get("success"):
                        self._logger.error(f"Failed to create login trace task: {result}")
                        return None
                    
                    self._logger.info(f"Login trace task creation request accepted")
                        
                except Exception as e:
                    self._logger.error(f"Failed to create login trace task: {e}")
                    return None
                
                # We expect count to increase by 1 when reRunLoginTrace=True
                expected_count = initial_count + 1
                self._logger.info(f"Waiting for login trace analyses to reach count {expected_count} (current: {initial_count})...")
            
            start_time = time.time()
            while time.time() - start_time < timeout:
                try:
                    # Query login trace analyses for this domain
                    count_query = {
                        "domain": domain,
                    }
                    count_res = self._monitor.admin_query_db(
                        collection="login_trace_analysis_tres",
                        method="count",
                        query=count_query,
                    )
                    current_count = count_res.get("data", 0)
                    
                    elapsed = int(time.time() - start_time)
                    self._logger.debug(f"Login trace count for {domain}: {current_count}/{expected_count} (elapsed: {elapsed}s)")
                    
                    # Check if we've reached the expected count
                    # For reRunLoginTrace=False, we already have expected_count set to initial_count
                    if current_count >= expected_count:
                        self._logger.info(f"Login trace analyses completed, extracting storage files...")
                        
                        # Fetch all login trace results for this domain
                        get_traces = {
                            "domain": domain,
                        }
                        traces_res = self._monitor.admin_query_db(
                            collection="login_trace_analysis_tres",
                            method="find_all",
                            query=get_traces,
                        )
                        results = traces_res.get("data", [])
                        
                        # Extract storage files grouped by host
                        storage_by_host: Dict[str, List[str]] = {}
                        for idx, result in enumerate(results):
                            try:
                                # Extract host from the login trace result
                                host = None
                                
                                # Try login_page_url first
                                login_page_url = result.get("login_trace_analysis_result", {}).get("login_page_url")
                                if login_page_url:
                                    from urllib.parse import urlparse
                                    parsed = urlparse(login_page_url)
                                    host = parsed.netloc
                                
                                # Fallback to scan_config.url
                                if not host:
                                    scan_url = result.get("scan_config", {}).get("url")
                                    if scan_url:
                                        from urllib.parse import urlparse
                                        parsed = urlparse(scan_url)
                                        host = parsed.netloc
                                
                                # Fallback to domain
                                if not host:
                                    host = domain
                                    if host and not host.startswith("www."):
                                        host = f"www.{host}"
                                
                                if not host:
                                    host = f"unknown_host_{result.get('_id', 'unknown')}"
                                
                                # Extract storage object_name
                                object_name = result.get("login_trace_analysis_result", {}).get(
                                    "login_trace_storage_state", {}
                                ).get("data", {}).get("object_name")
                                
                                if object_name:
                                    if host not in storage_by_host:
                                        storage_by_host[host] = []
                                    storage_by_host[host].append(object_name)
                                    self._logger.info(f"Found storage file for {host}: {object_name}")
                                
                            except (KeyError, TypeError) as e:
                                self._logger.debug(f"Error extracting storage from result {idx}: {e}")
                        
                        if storage_by_host:
                            self._logger.info(f"Total hosts with storage: {len(storage_by_host)}")
                            return storage_by_host
                        else:
                            if not reRunLoginTrace:
                                self._logger.error("No storage files found in existing traces and reRunLoginTrace=False - cannot proceed")
                                return None
                            self._logger.debug("No storage files found yet, waiting for trace completion...")
                            time.sleep(5)
                    else:
                        time.sleep(5)
                
                except Exception as e:
                    self._logger.error(f"Error checking results: {e}")
                    time.sleep(5)
            
            self._logger.error(f"Login trace analysis timeout")
            return None
            
        except Exception as e:
            self._logger.error(f"Error running login trace analysis: {e}")
            return None
    
    def get_storage_state(self, storage_file: str) -> Optional[StorageState]:
        """
        Retrieve session storage state from sso-monitor SERVICE ONLY.
        
        CRITICAL: This method loads storage state exclusively from sso-monitor API.
        If sso-monitor is unavailable or storage file not found, returns None and program exits.
        
        Args:
            storage_file: Path to storage file in sso-monitor (e.g., "/domain.com/uuid.json")
        
        Returns:
            StorageState object if successful, None otherwise (program exits if None)
            StorageState contains: cookies, origins (with localStorage/sessionStorage/indexedDB)
        """
        try:
            self._logger.info(f"Loading storage state from sso-monitor: {storage_file}")
            
            # Extract bucket name and storage path from the storage_file argument
            # storage_file format: "/domain/uuid.json" or just the path
            bucket_name = "login-trace-storage-state"
            storage_path = storage_file
            
            self._logger.debug(f"  Bucket: {bucket_name}")
            self._logger.debug(f"  Path: {storage_path}")
            
            try:
                storage_state = self._monitor.get_storage_file(
                    bucket_name=bucket_name,
                    storage_path=storage_path
                )
            except Exception as e:
                self._logger.error(f"✗ CRITICAL: Failed to retrieve from sso-monitor: {e}")
                self._logger.error(f"Ensure:")
                self._logger.error(f"  1. sso-monitor service is running on 127.0.0.1:8080")
                self._logger.error(f"  2. Storage bucket '{bucket_name}' exists")
                self._logger.error(f"  3. Storage path '{storage_path}' exists in the bucket")
                return None
            
            if not storage_state:
                self._logger.error(f"✗ Storage state is empty or None from sso-monitor")
                return None
            
            # Validate structure
            if not isinstance(storage_state, dict):
                self._logger.error(f"✗ Storage state is not a dict: {type(storage_state)}")
                return None
            
            # Log retrieved state structure
            cookies_count = len(storage_state.get('cookies', []))
            origins_count = len(storage_state.get('origins', []))
            
            self._logger.info(f"✓ Storage state retrieved from sso-monitor successfully")
            self._logger.info(f"  - Cookies: {cookies_count}")
            self._logger.info(f"  - Origins: {origins_count}")
            
            # Check for authentication indicators
            if cookies_count == 0 and origins_count == 0:
                self._logger.warning(f"⚠ Storage state is empty (no cookies or origins)")
            
            return storage_state
            
        except Exception as e:
            self._logger.error(f"✗ Unexpected error retrieving storage state: {e}")
            self._logger.debug(f"Exception type: {type(e)}")
            import traceback
            self._logger.debug(f"Traceback: {traceback.format_exc()}")
            return None
    
    def _try_load_storage_state_local(self, storage_path: str) -> Optional[StorageState]:
        """
        Fallback method: try to load storage state from a local file.
        
        Useful when sso-monitor service is unavailable but you have a local copy of the storage state.
        
        Args:
            storage_path: Path or filename to look for locally
        
        Returns:
            StorageState if found and valid, None otherwise
        """
        try:
            import json
            from pathlib import Path
            
            # Try various local paths
            possible_paths = [
                Path(storage_path),  # Direct path
                Path(".") / storage_path,  # Relative to current dir
                Path("./data") / storage_path,  # Under data/
                Path("./storage") / storage_path,  # Under storage/
            ]
            
            # Also try extracting just the filename from the path
            filename = Path(storage_path).name
            if filename != storage_path:
                possible_paths.extend([
                    Path(".") / filename,
                    Path("./data") / filename,
                    Path("./storage") / filename,
                ])
            
            for path in possible_paths:
                if path.exists() and path.is_file():
                    self._logger.debug(f"Found local storage file: {path}")
                    try:
                        with open(path, 'r') as f:
                            storage_state = json.load(f)
                        
                        # Validate it looks like a StorageState
                        if isinstance(storage_state, dict):
                            if 'cookies' in storage_state or 'origins' in storage_state:
                                self._logger.info(f"✓ Loaded valid StorageState from {path}")
                                return cast(StorageState, storage_state)
                    except Exception as e:
                        self._logger.debug(f"Failed to load {path}: {e}")
            
            self._logger.debug(f"No local storage state file found for {storage_path}")
            return None
            
        except Exception as e:
            self._logger.debug(f"Error in _try_load_storage_state_local: {e}")
            return None
    
    def automated_login_flow(
        self,
        landscape_task_id: str,
        context: BrowserContext,
        login_timeout: int = 900,
    ) -> Optional[Dict[str, str]]:
        """
        Run automated login flow using existing landscape task ID.
        
        Supports multiple hosts from a single landscape analysis.
        
        Workflow:
        1. Run login trace analysis on landscape task ID to perform login
        2. Extract resulting sessions per host
        
        Args:
            landscape_task_id: Task ID from a previously completed landscape analysis
            context: Playwright BrowserContext to apply session to
            login_timeout: Timeout for login trace analysis (seconds, default: 15 minutes)
        
        Returns:
            Dict mapping host to first successful storage file (one per host), or None if failed
            Example: {
                "example.com": "storage_file_1",
                "api.example.com": "storage_file_3"
            }
        """
        try:
            self._logger.info(f"Starting automated login flow with landscape task {landscape_task_id}")
            
            # Run login trace analysis
            storage_by_host = self.run_login_trace_analysis(landscape_task_id, timeout=login_timeout)
            if not storage_by_host:
                self._logger.error("Login trace analysis failed or found no valid logins")
                return None
            
            # Select first successful session per host
            selected_storage: Dict[str, str] = {}
            for host, storage_files in storage_by_host.items():
                if storage_files:
                    selected_storage[host] = storage_files[0]
                    self._logger.info(f"Selected storage for {host}: {storage_files[0]}")
            
            if not selected_storage:
                self._logger.error("No valid sessions selected")
                return None
            
            self._logger.info(f"Automated login flow completed successfully for {len(selected_storage)} host(s)")
            return selected_storage
            
        except Exception as e:
            self._logger.error(f"Error in automated login flow: {e}")
            return None
