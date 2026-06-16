import json
import logging
import time
from enum import Enum
from pathlib import Path
from typing import Tuple, List, Dict, Optional, Union

import pymongo
import requests
from playwright.sync_api import StorageState
from pymongo.synchronous.collection import Collection
from requests.auth import HTTPBasicAuth
from typing_extensions import Literal


class Status(Enum):
    DONE = "done"
    WAITING_LANDSCAPE = "waiting_landscape"
    WAITING_LOGIN = "waiting_login"
    WAITING_RESCAN = "waiting_rescan"
    LOGIN = "login"


class WaitNode:
    def __init__(self, id: str, status: Status):
        self.task_id = id
        self.status = status
        self.idp_count = 0
        self.storages = []
        self.rescan_iter = 0
        self.start_scan_id = ""

    def __str__(self) -> str:
        return (
            f"WaitNode(task_id={self.task_id},\n"
            f"         status={self.status},\n"
            f"         google_idps_found={self.idp_count},\n"
            f"         storages={self.storages},\n"
            f"         rescan_iter={self.rescan_iter},\n"
            f"         start_scan_id={self.start_scan_id})"
        )

    def __repr__(self) -> str:
        return self.__str__()


class WaitStruct:
    """
    Container structure that tracks the processing state of SSO-Monitor tasks

    Attributes:
        _items (dict[str, WaitNode]): Mapping of task IDs to their corresponding WaitNodes
    """

    def __init__(self):
        self._items: Dict[str, WaitNode] = {}

    def __str__(self) -> str:
        if not self._items:
            return "WaitStruct: (empty)"

        return "\n\n".join(str(node) for node in self._items.values())

    def _get(self, id: str) -> WaitNode:
        """
        Retrieve a WaitNode by ID.

        Args:
            id (str): Identifier of the node to retrieve.

        Returns:
            WaitNode: The corresponding node.

        Raises:
            RuntimeError: If no node with the given ID exists.
        """
        node = self._items.get(id)
        if node is None:
            raise RuntimeError(f"No element with id {id}")
        return node

    def add_item(self, id: str, status: Status):
        """
        Add a new WaitNode to the structure.

        Args:
            id (str): Task Id.
            status (Status): Initial status of the task.

        Raises:
            RuntimeError: If a node with the same ID already exists.
        """
        if id in self._items:
            raise RuntimeError(f"Element {id} already exists")
        self._items[id] = WaitNode(id, status)

    def set_status(self, id: str, new_status: Status) -> None:
        """
        Update the status of a specific task.

        Args:
            id (str): Task Id.
            new_status (Status): New status to assign.
        """

        self._get(id).status = new_status

    def set_idp_count(self, id: str, count: int) -> None:
        """
        Set the expected number of IDP login traces for a task.

        Args:
            id (str): Task Id.
            count (int): Number of expected IDPs.
        """
        self._get(id).idp_count = count

    def append_storage(self, id: str, storage_file: Tuple[str, str]) -> None:
        """
        Add a storage object to the task's storage list.

        Args:
            id (str): Task Id.
            path (str): Object storage filename.
        """

        self._get(id).storages.append(storage_file)

    def set_start_scan_id(self, id: str, scan_id: str) -> None:
        """
        Store the scan ID produced during the initial landscape analysis.

        Args:
            id (str): Task Id.
            scan_id (str): The scan ID.
        """

        self._get(id).start_scan_id = scan_id

    def inc_rescan_iter(self, id: str) -> None:
        """
        Increment the rescan iteration counter for a task.

        Args:
            id (str): Task Id.
        """

        self._get(id).rescan_iter += 1

    def set_rescan_iter(self, id: str, val: int) -> None:
        """
        Set the number of the current rescan iterations.

        Args:
            id (str): Task Id.
            val (int): Number of the current rescan iterations.

        Returns:
            None
        """

        self._get(id).rescan_iter = val

    def get_idp_count(self, id: str) -> int:
        """
        Get the expected number of IDP traces for a task.

        Args:
            id (str): Task Id.

        Returns:
            int: The expected IDP number
        """

        return self._get(id).idp_count

    def get_storages(self, id: str) -> List[Tuple[str, str]]:
        """
        Retrieve the list of storage object filenames.

        Args:
            id (str): Task Id.

        Returns:
            list[Tuple[str, str]]: List of tuples containing (bucket_name, object_path) of the associated task.
        """

        return self._get(id).storages

    def get_items(self) -> dict:
        """
        Return the full mapping of task IDs to WaitNodes.

        Returns:
            dict[str, WaitNode]: All registered wait nodes.
        """

        return self._items

    def get_start_scan_id(self, id: str) -> str:
        """
        Get the initial scan ID for a task.

        Args:
            id (str): Task Id.

        Returns:
            str: Associated initial scan_id
        """

        return self._get(id).start_scan_id

    def get_rescan_iter(self, id: str) -> int:
        """
        Get the current amount of rescan attempts.

        Args:
            id (str): Task Id.

        Returns:
            int: Rescan iteration count.
        """

        return self._get(id).rescan_iter

    def finished(self) -> bool:
        """
        Checks if all nodes are in state DONE.

        Returns:
            bool: True if every node is in state DONE
        """
        return all(node.status == Status.DONE for node in self._items.values())

    def update_keys(self, keys_to_update: List[Tuple[str, str]]) -> None:
        """
        Replace old task IDs with new ones after rescan, preserving node state.

        Args:
            keys_to_update (list[Tuple[str, str]]):
                A list of (old_id, new_id) pairs for renaming tasks.
        """

        for old_key, new_key in keys_to_update:
            node = self._items.pop(old_key)
            node.task_id = new_key
            self._items[new_key] = node


class SSOMonitor:
    """
    This class provides functionalities to interact with SSO-Monitor in order to perform operations
    such as landscape-analysis and login-trace-analysis on websites using SSO integrations

    Attributes:
        _servere_addr: The server address that runs SSO-Monitor
        _credentials: HTTP Basic authentication credentials
        _start_timestamp: Timestamp at which the monitor instance is created
        _db_client: MongoDB client connection
        _db: MongoDB database instace
        _api_tasks: API endpoint for tasks.
        _api_scans: API endpoint for scans.
        _api_object: API endpoint for objects.
        _api_admin: API endpoint for admin operations.
    """

    def __init__(
        self,
        server_addr: str = "localhost",
        admin_username: str = "admin",
        admin_password="changeme",
        list_offset: int = 1,
        list_limit: int = 100,
    ):
        """
        Initialize the SSOMonitor instance.

        Args:
            server_addr: The address of the SSO monitoring server. Defaults to "localhost".
            admin_username: Administrator username for API authentication. Defaults to "admin".
            admin_password: Administrator password for API authentication. Defaults to "changeme".
            offset (int): Starting position in list for multi-domain scans.
            limit (int): Maximum number of domains for multi-domain scans.
        """
        self._server_addr = server_addr
        self._credentials = HTTPBasicAuth(admin_username, admin_password)
        self._start_timestamp = time.time()
        
        # Get MongoDB connection details from environment or derive from server_addr
        import os
        mongodb_host = os.environ.get('MONGODB_HOST')
        mongodb_port = os.environ.get('MONGODB_PORT', '27017')
        
        if not mongodb_host:
            # Extract host from server_addr (in case it includes port like "127.0.0.1:8080")
            if ':' in server_addr and not server_addr.startswith('['):  # Avoid IPv6 addresses
                mongodb_host = server_addr.split(':')[0]
            else:
                mongodb_host = server_addr
        
        self._db_client = pymongo.MongoClient(f"mongodb://{mongodb_host}:{mongodb_port}/")
        self._db = self._db_client["sso-monitor"]

        # API URLs: server_addr may include port (e.g., "host.docker.internal:8080") or just host
        if ':' in server_addr and not server_addr.startswith('['):
            # server_addr already includes port
            api_base = f"http://{server_addr}"
        else:
            # server_addr is just host, add default port 8080
            api_base = f"http://{server_addr}:8080"
        
        self._api_tasks = f"{api_base}/api/tasks"
        self._api_scans = f"{api_base}/api/scans"
        self._api_object = f"{api_base}/api/object"
        self._api_admin = f"{api_base}/api/admin"

        self._wait_struct = WaitStruct()
        self._list_offset = list_offset
        self._list_limit = list_limit

    @staticmethod
    def landscape_config_single(domain: str) -> dict:
        """
        Builds the default configuration for a landscape_anlysis to be sent with the PUT request

        Args:
            domain (str): The website domain to target

        Returns:
            dict: contains the default configuration to make a successful request
        """
        return {
            "scan_config": {"scan_id": "", "scan_type": "single", "domain": domain},
            "landscape_analysis_config": {
                "browser_config": {
                    "name": "CHROMIUM",
                    "width": 1920,
                    "height": 1080,
                    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",
                    "extensions": ["chromium/isdcac-v1.1.1"],
                    "scripts": [],
                    "headless": False,
                    "locale": "en-US",
                    "wait_for_networkidle": True,
                    "timeout_default": 30,
                    "timeout_navigation": 30,
                    "timeout_networkidle": 5,
                    "sleep_after_onload": 0,
                    "sleep_after_networkidle": 2,
                },
                "login_page_config": {
                    "login_page_strategy_scope": [
                        "PATHS",
                        "CRAWLING",
                        "METASEARCH",
                        "SITEMAP",
                        "HOMEPAGE",
                    ],
                    "login_page_url_regexes": [
                        {
                            "regex": "/(show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 99,
                        },
                        {
                            "regex": "/(auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 99,
                        },
                        {
                            "regex": "/(sso|oauth|openid|identity)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(accounts?|profiles?|users?)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(register|registration)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(manage|managing|anmelden|portal|dashboard)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 97,
                        },
                        {
                            "regex": "/connect(ing|ion|ed)?(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 97,
                        },
                        {
                            "regex": "/(show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)",
                            "priority": 89,
                        },
                        {
                            "regex": "/(auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)",
                            "priority": 89,
                        },
                        {"regex": "/(sso|oauth|openid|identity)", "priority": 88},
                        {"regex": "/(accounts?|profiles?|users?)", "priority": 88},
                        {"regex": "/(register|registration)", "priority": 88},
                        {
                            "regex": "/(manage|managing|anmelden|portal|dashboard)",
                            "priority": 87,
                        },
                        {"regex": "/connect(ing|ion|ed)?", "priority": 87},
                        {
                            "regex": "[^a-z](show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)[^a-z]",
                            "priority": 79,
                        },
                        {
                            "regex": "[^a-z](auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)[^a-z]",
                            "priority": 79,
                        },
                        {
                            "regex": "[^a-z](sso|oauth|openid|identity)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](accounts?|profiles?|users?)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](register|registration)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](manage|managing|anmelden|portal|dashboard)[^a-z]",
                            "priority": 77,
                        },
                        {"regex": "[^a-z]connect(ing|ion|ed)?[^a-z]", "priority": 77},
                    ],
                    "login_page_element_keywords": [
                        "login",
                        "log in",
                        "log-in",
                        "log_in",
                        "logon",
                        "log on",
                        "log-on",
                        "log_on",
                        "signin",
                        "sign in",
                        "sign-in",
                        "sign_in",
                        "signup",
                        "sign up",
                        "sign-up",
                        "sign_up",
                        "signon",
                        "sign on",
                        "sign-on",
                        "sign_on",
                        "register",
                        "registration",
                        "anmelden",
                        "registrieren",
                    ],
                    "manual_strategy_config": {"login_page_candidates": []},
                    "paths_strategy_config": {
                        "paths": [
                            "/login",
                            "/log-in",
                            "/log_in",
                            "/signin",
                            "/sign-in",
                            "/sign_in",
                            "/account",
                            "/account/login",
                            "/account/log-in",
                            "/account/log_in",
                            "/account/signin",
                            "/account/sign-in",
                            "/account/sign_in",
                            "/accounts",
                            "/accounts/login",
                            "/accounts/signin",
                            "/profile",
                            "/profile/login",
                            "/profile/signin",
                            "/user/login",
                            "/user/signin",
                            "/users/login",
                            "/users/signin",
                            "/users/connect",
                            "/auth",
                            "/auth/login",
                            "/auth/signin",
                            "/m/login",
                            "/m/signin",
                            "/registration",
                            "/registration/login",
                            "/registration/signin",
                            "/.well-known/change-password",
                        ],
                        "subdomains": ["login", "signin", "account", "profile", "auth"],
                    },
                    "crawling_strategy_config": {
                        "max_anchor_candidates": 1,
                        "max_element_candidates": 1,
                        "max_elements_to_click": 10,
                    },
                    "sitemap_strategy_config": {
                        "max_candidates": 1,
                        "max_recursion_level": 0,
                        "max_sitemap_size": 50000000,
                        "timeout_fetch_sitemap": 10,
                    },
                    "robots_strategy_config": {
                        "max_candidates": 1,
                        "timeout_fetch_robots": 10,
                    },
                    "metasearch_strategy_config": {
                        "search_term": "%s login",
                        "search_engines": [
                            "BING",
                            "BRAVE",
                            "DUCKDUCKGO",
                            "GOOGLE",
                            "MOJEEK",
                            "QWANT",
                            "STARTPAGE",
                            "WIBY",
                            "YAHOO",
                            "SEZNAM",
                            "GOO",
                            "NAVER",
                            "PETALSEARCH",
                            "YEP",
                        ],
                        "search_results_number": 3,
                    },
                },
                "idp_config": {
                    "idp_scope": [
                        "APPLE",
                        "FACEBOOK",
                        "GOOGLE",
                        "TWITTER_1.0",
                        "LINKEDIN",
                        "MICROSOFT",
                        "BAIDU",
                        "GITHUB",
                        "QQ",
                        "SINA_WEIBO",
                        "WECHAT",
                    ]
                },
                "recognition_strategy_config": {
                    "recognition_strategy_scope": [
                        "KEYWORD-CSS",
                        "LOGO",
                        "REQUEST",
                        "NAVIGATOR_CREDENTIALS",
                        "LASTPASS_ICON",
                        "METADATA",
                    ],
                    "recognition_mode": "FAST",
                },
                "keyword_recognition_config": {
                    "keywords": [
                        "login with %s",
                        "log in with %s",
                        "logon with %s",
                        "log on with %s",
                        "signin with %s",
                        "sign in with %s",
                        "signup with %s",
                        "sign up with %s",
                        "signon with %s",
                        "sign on with %s",
                        "continue with %s",
                        "connect with %s",
                        "login using %s",
                        "log in using %s",
                        "logon using %s",
                        "log on using %s",
                        "signin using %s",
                        "sign in using %s",
                        "signup using %s",
                        "sign up using %s",
                        "signon using %s",
                        "sign on using %s",
                        "continue using %s",
                        "connect using %s",
                        "use %s",
                        "mit %s anmelden",
                        "mit %s einloggen",
                        "mit %s registrieren",
                        "mit %s fortfahren",
                        "mit %s fortsetzen",
                        "mit %s verbinden",
                        "%s verwenden zum anmelden",
                        "%s verwenden zum einloggen",
                        "%s verwenden zum registrieren",
                        "%s verwenden zum fortfahren",
                        "%s verwenden zum verbinden",
                        "%s verwenden",
                        "weiter mit %s",
                        "anmelden mit %s",
                        "über %s fortfahren",
                        "masuk dengan %s",
                        "entrar com %s",
                        "continuar com o %s",
                        "daftar/masuk lewat %s",
                        "使用 %s 登录",
                    ],
                    "xpath": ["//*"],
                    "max_elements_to_click": 3,
                },
                "logo_recognition_config": {
                    "logo_size": "100x100",
                    "max_matching": 0.9,
                    "upper_bound": 0.8,
                    "lower_bound": 0.7,
                    "scale_upper_bound": 0.5,
                    "scale_lower_bound": 0.12,
                    "scale_method": "scale_template",
                    "scale_space": "linspace",
                    "scale_order": "descending",
                    "match_intensity": 10,
                    "match_algorithm": 5,
                    "max_elements_to_click": 3,
                },
                "artifacts_config": {
                    "store_login_page_candidate_screenshot": True,
                    "store_sso_button_detection_screenshot": True,
                    "store_idp_screenshot": True,
                    "store_idp_har": True,
                    "store_login_page_analysis_har": False,
                    "store_sitemap": False,
                    "store_robots": False,
                },
            },
        }

    @staticmethod
    def landscape_config_rescan(scan_id: str):
        """
        Builds the default configuration for a landscape_rescan to be sent with the PUT request.

        Args:
            scan_id: Identifier of the previous scan to rescan.

        Returns:
            dict: Contains the rescan configuration.
        """

        return {
            "scan_config": {
                "scan_id": "",
                "scan_type": "rescan-login-pages",
                "reference_scan_id": scan_id,
            },
            "landscape_analysis_config": {
                "browser_config": {
                    "name": "CHROMIUM",
                    "width": 1920,
                    "height": 1080,
                    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",
                    "extensions": ["chromium/isdcac-v1.1.1"],
                    "scripts": [],
                    "headless": False,
                    "locale": "en-US",
                    "wait_for_networkidle": True,
                    "timeout_default": 30,
                    "timeout_navigation": 30,
                    "timeout_networkidle": 5,
                    "sleep_after_onload": 0,
                    "sleep_after_networkidle": 2,
                },
                "login_page_config": {
                    "login_page_strategy_scope": [
                        "PATHS",
                        "CRAWLING",
                        "METASEARCH",
                        "SITEMAP",
                        "HOMEPAGE",
                    ],
                    "login_page_url_regexes": [
                        {
                            "regex": "/(show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 99,
                        },
                        {
                            "regex": "/(auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 99,
                        },
                        {
                            "regex": "/(sso|oauth|openid|identity)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(accounts?|profiles?|users?)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(register|registration)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 98,
                        },
                        {
                            "regex": "/(manage|managing|anmelden|portal|dashboard)(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 97,
                        },
                        {
                            "regex": "/connect(ing|ion|ed)?(/.*|\\?.*|\\#.*|\\s*)$",
                            "priority": 97,
                        },
                        {
                            "regex": "/(show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)",
                            "priority": 89,
                        },
                        {
                            "regex": "/(auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)",
                            "priority": 89,
                        },
                        {"regex": "/(sso|oauth|openid|identity)", "priority": 88},
                        {"regex": "/(accounts?|profiles?|users?)", "priority": 88},
                        {"regex": "/(register|registration)", "priority": 88},
                        {
                            "regex": "/(manage|managing|anmelden|portal|dashboard)",
                            "priority": 87,
                        },
                        {"regex": "/connect(ing|ion|ed)?", "priority": 87},
                        {
                            "regex": "[^a-z](show|users?|web|sso)*[_\\-\\s]*(log|sign)[_\\-\\s]*(in|up|on)[^a-z]",
                            "priority": 79,
                        },
                        {
                            "regex": "[^a-z](auth|authn|authenticate|authentication|auth(s|z)|authori(s|z)e|authori(s|z)ation)[^a-z]",
                            "priority": 79,
                        },
                        {
                            "regex": "[^a-z](sso|oauth|openid|identity)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](accounts?|profiles?|users?)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](register|registration)[^a-z]",
                            "priority": 78,
                        },
                        {
                            "regex": "[^a-z](manage|managing|anmelden|portal|dashboard)[^a-z]",
                            "priority": 77,
                        },
                        {"regex": "[^a-z]connect(ing|ion|ed)?[^a-z]", "priority": 77},
                    ],
                    "login_page_element_keywords": [
                        "login",
                        "log in",
                        "log-in",
                        "log_in",
                        "logon",
                        "log on",
                        "log-on",
                        "log_on",
                        "signin",
                        "sign in",
                        "sign-in",
                        "sign_in",
                        "signup",
                        "sign up",
                        "sign-up",
                        "sign_up",
                        "signon",
                        "sign on",
                        "sign-on",
                        "sign_on",
                        "register",
                        "registration",
                        "anmelden",
                        "registrieren",
                    ],
                    "manual_strategy_config": {"login_page_candidates": []},
                    "paths_strategy_config": {
                        "paths": [
                            "/login",
                            "/log-in",
                            "/log_in",
                            "/signin",
                            "/sign-in",
                            "/sign_in",
                            "/account",
                            "/account/login",
                            "/account/log-in",
                            "/account/log_in",
                            "/account/signin",
                            "/account/sign-in",
                            "/account/sign_in",
                            "/accounts",
                            "/accounts/login",
                            "/accounts/signin",
                            "/profile",
                            "/profile/login",
                            "/profile/signin",
                            "/user/login",
                            "/user/signin",
                            "/users/login",
                            "/users/signin",
                            "/users/connect",
                            "/auth",
                            "/auth/login",
                            "/auth/signin",
                            "/m/login",
                            "/m/signin",
                            "/registration",
                            "/registration/login",
                            "/registration/signin",
                            "/.well-known/change-password",
                        ],
                        "subdomains": ["login", "signin", "account", "profile", "auth"],
                    },
                    "crawling_strategy_config": {
                        "max_anchor_candidates": 1,
                        "max_element_candidates": 1,
                        "max_elements_to_click": 10,
                    },
                    "sitemap_strategy_config": {
                        "max_candidates": 1,
                        "max_recursion_level": 0,
                        "max_sitemap_size": 50000000,
                        "timeout_fetch_sitemap": 10,
                    },
                    "robots_strategy_config": {
                        "max_candidates": 1,
                        "timeout_fetch_robots": 10,
                    },
                    "metasearch_strategy_config": {
                        "search_term": "%s login",
                        "search_engines": [
                            "BING",
                            "BRAVE",
                            "DUCKDUCKGO",
                            "GOOGLE",
                            "MOJEEK",
                            "QWANT",
                            "STARTPAGE",
                            "WIBY",
                            "YAHOO",
                            "SEZNAM",
                            "GOO",
                            "NAVER",
                            "PETALSEARCH",
                            "YEP",
                        ],
                        "search_results_number": 3,
                    },
                },
                "idp_config": {
                    "idp_scope": [
                        "APPLE",
                        "FACEBOOK",
                        "GOOGLE",
                        "TWITTER_1.0",
                        "LINKEDIN",
                        "MICROSOFT",
                        "BAIDU",
                        "GITHUB",
                        "QQ",
                        "SINA_WEIBO",
                        "WECHAT",
                    ]
                },
                "recognition_strategy_config": {
                    "recognition_strategy_scope": [
                        "KEYWORD-CSS",
                        "LOGO",
                        "REQUEST",
                        "NAVIGATOR_CREDENTIALS",
                        "LASTPASS_ICON",
                        "METADATA",
                    ],
                    "recognition_mode": "FAST",
                },
                "keyword_recognition_config": {
                    "keywords": [
                        "login with %s",
                        "log in with %s",
                        "logon with %s",
                        "log on with %s",
                        "signin with %s",
                        "sign in with %s",
                        "signup with %s",
                        "sign up with %s",
                        "signon with %s",
                        "sign on with %s",
                        "continue with %s",
                        "connect with %s",
                        "login using %s",
                        "log in using %s",
                        "logon using %s",
                        "log on using %s",
                        "signin using %s",
                        "sign in using %s",
                        "signup using %s",
                        "sign up using %s",
                        "signon using %s",
                        "sign on using %s",
                        "continue using %s",
                        "connect using %s",
                        "use %s",
                        "mit %s anmelden",
                        "mit %s einloggen",
                        "mit %s registrieren",
                        "mit %s fortfahren",
                        "mit %s fortsetzen",
                        "mit %s verbinden",
                        "%s verwenden zum anmelden",
                        "%s verwenden zum einloggen",
                        "%s verwenden zum registrieren",
                        "%s verwenden zum fortfahren",
                        "%s verwenden zum verbinden",
                        "%s verwenden",
                        "weiter mit %s",
                        "anmelden mit %s",
                        "über %s fortfahren",
                        "masuk dengan %s",
                        "entrar com %s",
                        "continuar com o %s",
                        "daftar/masuk lewat %s",
                        "使用 %s 登录",
                    ],
                    "xpath": ["//*"],
                    "max_elements_to_click": 3,
                },
                "logo_recognition_config": {
                    "logo_size": "100x100",
                    "max_matching": 0.9,
                    "upper_bound": 0.8,
                    "lower_bound": 0.7,
                    "scale_upper_bound": 0.5,
                    "scale_lower_bound": 0.12,
                    "scale_method": "scale_template",
                    "scale_space": "linspace",
                    "scale_order": "descending",
                    "match_intensity": 10,
                    "match_algorithm": 5,
                    "max_elements_to_click": 3,
                },
                "artifacts_config": {
                    "store_login_page_candidate_screenshot": True,
                    "store_sso_button_detection_screenshot": True,
                    "store_idp_screenshot": True,
                    "store_idp_har": True,
                    "store_login_page_analysis_har": False,
                    "store_sitemap": False,
                    "store_robots": False,
                },
            },
        }

    @staticmethod
    def login_trace_config(
        task_id: str, idp_username: Optional[str] = None, idp_password: Optional[str] = None
    ) -> dict:
        """
        Builds the default configuration for a login_trance_anlysis to be sent with the PUT request.

        Args:
            task_id (str): Identifier of the landscape analysis task to trace.
            idp_username (Optional[str]): Username for IDP authentication.
            idp_password (Optional[str]): Password for IDP authentication.

        Returns:
            dict: Contains the login trace analysis configuration.
        """
        return {
            "scan_config": {
                "scan_id": "",
                "scan_type": "task",
                "target_task_id": task_id,
            },
            "login_trace_analysis_config": {
                "idp_credentials": [
                    {
                        "idp_name": "GOOGLE",
                        "idp_username": idp_username,
                        "idp_password": idp_password,
                        "idp_cookie_store": "[]",
                    }
                ]
            },
        }

    def create_task(
        self,
        type: Literal["landscape", "rescan", "login_trace"],
        target: Optional[str] = None,
        idp_username: Optional[str] = None,
        idp_password: Optional[str] = None,
    ) -> dict:
        """
        Creates a new analysis task on SSO-Monitor.

        Args:
            type (str): Type of task to create.
            target (Optional[str]): Target of the analysis.
                - Target domain for the landscape.
                - Target scan_id for the rescan.
                - Target task_id for the login_trace.
            idp_username (Optional[str]): Username for IDP authentication. Used with "login_trace".
            idp_password (Optional[str]): Password for IDP authentication. Used with "login_trace".

        Returns:
            bool: Indicates task creation success.

        Raises:
            RuntimeError: If required parameters are missing or task type is invalid.
        """
        r = None

        if type == "landscape":
            if target is None:
                raise RuntimeError("invalid target")

            r = requests.put(
                f"{self._api_tasks}/landscape_analysis/treq",
                json=self.landscape_config_single(target),
                auth=self._credentials,
            )

        elif type == "rescan":
            if target is None:
                raise RuntimeError("invalid rescan target")
            r = requests.put(
                f"{self._api_tasks}/landscape_analysis/treq",
                json=self.landscape_config_rescan(target),
                auth=self._credentials,
            )
        elif type == "login_trace":
            if target is None:
                raise RuntimeError("invalid target")

            r = requests.put(
                f"{self._api_tasks}/login_trace_analysis/treq",
                json=self.login_trace_config(target, idp_username, idp_password),
                auth=self._credentials,
            )

        if r is None:
            raise RuntimeError("This type of task does not exist")

        logging.info(f"Response status: {r.status_code}")
        logging.info(f"Response text: {r.text}")
        try:
            return json.loads(r.text)
        except json.JSONDecodeError as e:
            logging.error(f"Failed to parse JSON response: {e}")
            logging.error(f"Response content: {r.text[:500]}")
            raise

    def admin_query_db(
        self,
        collection: str,
        method: Literal["find_all", "count", "find_one", "update_many"],
        query: dict = {},
        proj: dict = {},
    ) -> dict:
        """
        Executes a database query through the admin API.

        Args:
            collection (str): Name of the MongoDB collection to query.
            method (str): Query method to execute. Defaults to "find_all".
            query (dict): MongoDB query filter.
            proj (dict): MongoDB projection for returned fields.

        Returns:
            dict: Parsed JSON response containing query results.
        """
        data = {
            "collection": collection,
            "method": method,
            "projection": json.dumps(proj),
            "query": json.dumps(query),
        }

        r = requests.post(
            f"{self._api_admin}/db_query", json=data, auth=self._credentials
        )

        return json.loads(r.text)

    def get_storage_file(self, bucket_name: str, storage_path: str) -> StorageState:
        """
        Retrieves a file from SSO-Montior's storage service.

        Args:
            bucket_name (str): Name of the storage bucket.
            storage_path (str): Path to the object within the bucket.

        Returns:
            StorageState: Parsed storage state object.
        """
        params = {
            "bucket_name": bucket_name,
            "object_name": storage_path,
            "export": False,
        }

        r = requests.get(f"{self._api_object}/", params=params, auth=self._credentials)
        return json.loads(r.text)

    def upload_list(
        self,
        list_id: str,
        list_path: Union[str, Path],
        rank_index: int = 0,
        domain_index: int = 1,
    ) -> requests.Response:
        """
        Uploads a domain list file to the server.

        Args:
            list_id (str): Unique identifier for the list.
            list_path (str): Path to the list file to upload.
            rank_index (int): Column index for rank data.
            domain_index (int): Column index for domain data.

        Returns:
            dict: Parsed JSON response indicating upload status.
        """
        params = {
            "list_id": list_id,
            "list_rank_index": rank_index,
            "list_domain_index": domain_index,
        }

        with open(list_path, "rb") as f:
            file_data = f.read()

        files = {"list_file": file_data}

        r = requests.put(
            f"{self._api_admin}/top_sites_lists",
            params=params,
            files=files,
            auth=self._credentials,
        )

        return json.loads(r.text)

    def _upload_if_required(self, list_id: str, list_path: Union[Path, str]):
        """
        Check the existence of a list_id, it then uploads the given list to SSO-Monitor if it doesn't exist

        Args:
            list_id (str): name of the list to upload.
            list_path (Union[Path, str]): Path on the system of the list to upload.

        Returns:
            None
        """
        if list_id in self.get_lists():
            raise RuntimeError(f"A list called {list_id} already exists")

        logging.info(f"Uploading list: {list_id} from {list_path}")
        self.upload_list(list_id, list_path)

    def get_lists(self) -> List[str]:
        """
        Retrieves available domain lists from the server.

        Args:
            list_id (str): Identifier of the list to retrieve.

        Returns:
            list[str]: Domain list ids memorized on the server.
        """
        r = requests.get(f"{self._api_admin}/top_sites_lists")

        return json.loads(r.text)

    def read_list(self, list_id: str, list_offset: int = 1, list_limit: int = 100) -> List[str]:
        """
        Gives all the domain names of a list in SSO-Monitor

        Args:
            list_id (str): id of the list
            offset (int): Starting position in list.
            limit (int): Maximum number of domains.

        Returns:
            list[str]: a list containing all the domains
        """
        documents = self.get_collection("top_sites_lists").find(
            {"id": list_id}, {"_id": 0, "domain": 1}
        )
        domains = [e.get("domain") for e in list(documents)]

        return domains[list_offset-1: list_offset+list_limit]

    def get_collection(self, collection: str) -> Collection:
        """
        Gets a MongoDB collection object.

        Args:
            collection (str): Name of the collection to retrieve.

        Returns:
            MongoDB Collection object for the specified collection.
        """
        return self._db[collection]

    def __update_tasks_status(
        self,
        idp_username: str,
        idp_password: str,
        sleep_time: int = 30,
        retries: int = 3,
    ) -> None:
        """
        Monitors and updates the status of tasks in the WaitStruct.

        At each sleep_time it checks task in the WaitStruct, checking the
        progress of landscape analysis, login trace analysis, and rescans. Task
        statuses are updated in-place, and rescans are triggered when required.

        Args:
            idp_username (str): Username for login trace analysis.
            idp_password (str): Password for login trace analysis.
            sleep_time (int, optional): Number of seconds to wait between monitoring cycles.
            retries (int, optional): Maximum number of rescan attempts per task.

        Returns:
            None
        """

        logging.info(
            f"Starting task status monitoring loop with {len(self._wait_struct.get_items())} tasks (sleep={sleep_time}s, max_retries={retries})",
            extra={
                "total_tasks": len(self._wait_struct.get_items()),
                "sleep_interval": sleep_time,
                "max_retries": retries,
            },
        )

        while True:
            tasks_to_update = []

            for task_id, values in self._wait_struct.get_items().items():
                get_task = {
                    "task_config.task_timestamp_request_sent": {
                        "$gte": self._start_timestamp
                    },
                    "task_config.task_id": task_id,
                }

                if values.status == Status.DONE:
                    continue

                elif values.status in (Status.WAITING_LANDSCAPE, Status.WAITING_RESCAN):
                    logging.debug(
                        f"Checking landscape analysis completion for task {task_id} (status: {values.status.name})",
                        extra={"task_id": task_id, "status": values.status.name},
                    )

                    res = self.admin_query_db(
                        collection="landscape_analysis_tres",
                        method="find_one",
                        query=get_task,
                    )
                    landscape = res.get("data")
                    if landscape:
                        scan_id = landscape.get("scan_config", {}).get("scan_id")
                        logging.info(
                            f"Landscape analysis completed for task {task_id} (scan_id: {scan_id})",
                            extra={
                                "task_id": task_id,
                                "scan_id": scan_id,
                                "status": values.status.name,
                            },
                        )

                        if values.status == Status.WAITING_LANDSCAPE:
                            self._wait_struct.set_start_scan_id(task_id, scan_id)

                        self._wait_struct.set_status(task_id, Status.LOGIN)
                    else:
                        logging.debug(
                            f"Landscape analysis still pending for task {task_id}",
                            extra={"task_id": task_id},
                        )

                elif values.status == Status.LOGIN:
                    logging.info(
                        f"Initiating login trace analysis for task {task_id}",
                        extra={"task_id": task_id},
                    )
                    idps = self.login_trace_analysis(
                        task_id, idp_username, idp_password
                    )
                    self._wait_struct.set_idp_count(task_id, idps)
                    self._wait_struct.set_status(task_id, Status.WAITING_LOGIN)

                    logging.info(
                        f"Login traces requested for task {task_id} (expecting {idps} IDPs)",
                        extra={"task_id": task_id, "expected_idp_count": idps},
                    )

                elif values.status == Status.WAITING_LOGIN:
                    # Count number of completed login traces associated to task_id in MongoDB
                    get_traces = {
                        "task_config.task_timestamp_request_sent": {
                            "$gte": self._start_timestamp
                        },
                        "scan_config.target_task_id": task_id,
                    }
                    idps = self.admin_query_db(
                        "login_trace_analysis_tres", "count", query=get_traces
                    ).get("data", 0)
                    expected = self._wait_struct.get_idp_count(task_id)

                    logging.debug(
                        f"Login trace progress for task {task_id}: {idps}/{expected} completed",
                        extra={
                            "task_id": task_id,
                            "completed_traces": idps,
                            "expected_traces": expected,
                        },
                    )

                    if expected == idps:
                        rescan_iter = self._wait_struct.get_rescan_iter(task_id)
                        if self._check_idp_success(task_id) or rescan_iter >= retries:
                            self._wait_struct.set_status(task_id, Status.DONE)
                            logging.info(
                                f"Task {task_id} completed (rescans: {rescan_iter}, max_retries_reached: {rescan_iter >= retries})",
                                extra={
                                    "task_id": task_id,
                                    "rescan_iterations": rescan_iter,
                                    "max_retries_reached": rescan_iter >= retries,
                                },
                            )
                        else:
                            scan_id = self._wait_struct.get_start_scan_id(task_id)
                            self._wait_struct.inc_rescan_iter(task_id)
                            new_task = self.rescan_analysis(scan_id)
                            tasks_to_update.append((task_id, new_task))

                            self._wait_struct.set_status(task_id, Status.WAITING_RESCAN)
                            logging.warning(
                                f"Rescan triggered for task {task_id} -> {new_task} (iteration {rescan_iter}/{retries})",
                                extra={
                                    "old_task_id": task_id,
                                    "new_task_id": new_task,
                                    "scan_id": scan_id,
                                    "rescan_iteration": rescan_iter,
                                    "max_retries": retries,
                                },
                            )

            if tasks_to_update:
                logging.info(
                    f"Updating {len(tasks_to_update)} task keys after rescan",
                    extra={
                        "update_count": len(tasks_to_update),
                        "updates": tasks_to_update,
                    },
                )
                self._wait_struct.update_keys(tasks_to_update)

            if self._wait_struct.finished():
                logging.info(
                    f"All {len(self._wait_struct.get_items())} tasks completed - exiting monitoring loop",
                    extra={"total_tasks": len(self._wait_struct.get_items())},
                )
                break

            logging.debug(
                f"Task status summary:\n{self._wait_struct}",
                extra={"wait_struct": str(self._wait_struct)},
            )
            logging.debug(f"------ Sleeping for {sleep_time} s... ------ \n\n")
            time.sleep(sleep_time)

    def _check_idp_success(self, task_id: str) -> bool:
        """
        Check if any IdP login trace succeeded for the given task.
        Adds successful storage objects to the associated WaitStruct.storage

        Args:
            task_id: Task Id.

        Returns:
            bool: True if at least one IdP login trace succeded, False otherwise
        """
        logging.info(
            f"Checking IdP login success status for task {task_id}",
            extra={"task_id": task_id},
        )

        get_traces = {
            "task_config.task_timestamp_request_sent": {"$gte": self._start_timestamp},
            "scan_config.target_task_id": task_id,
        }

        res = self.admin_query_db(
            collection="login_trace_analysis_tres", method="find_all", query=get_traces
        )
        docs = res.get("data", [])

        logging.info(
            f"Fetched {len(docs)} login trace documents for task {task_id}",
            extra={"task_id": task_id, "document_count": len(docs)},
        )

        successful_logins = 0
        failed_logins = 0
        for doc in docs:
            result = doc.get("login_trace_analysis_result", {})
            error = result.get("error")
            idp_response = result.get("idp_login_response")

            logging.info(
                "Evaluating login trace result",
                extra={
                    "task_id": task_id,
                    "error_present": bool(error),
                    "has_idp_response": bool(idp_response),
                },
            )

            if not error and idp_response:
                storage_state = result.get("login_trace_storage_state", {})
                bucket_name = storage_state.get("data", {}).get("bucket_name")
                object_name = storage_state.get("data", {}).get("object_name")

                if object_name:
                    self._wait_struct.append_storage(
                        task_id, (bucket_name, object_name)
                    )
                    logging.info(
                        f"Successfully stored IDP login trace for task {task_id}: {bucket_name}{object_name}",
                        extra={
                            "task_id": task_id,
                            "bucket_name": bucket_name,
                            "object_name": object_name,
                        },
                    )
                    successful_logins += 1
                else:
                    logging.warning(
                        f"IdP login succeeded for task {task_id} but no storage object found",
                        extra={"task_id": task_id},
                    )
            else:
                logging.debug(
                    f"IdP login trace failed for task {task_id} (error: {bool(error)}, response: {bool(idp_response)})",
                    extra={
                        "task_id": task_id,
                        "has_error": bool(error),
                        "has_idp_response": bool(idp_response),
                        "error_message": str(error) if error else None,
                    },
                )
                failed_logins += 1

        logging.info(
            f"IDP login check for task {task_id}: {successful_logins} successful, {failed_logins} failed (total: {len(docs)})",
            extra={
                "task_id": task_id,
                "successful_logins": successful_logins,
                "failed_logins": failed_logins,
                "total_checked": len(docs),
                "has_success": successful_logins > 0,
            },
        )

        return successful_logins > 0

    def landscape_analysis(
        self,
        list_id: Optional[str] = None,
        domain: Optional[str] = None,
    ) -> List[str]:
        """
        Performs landscape analysis on specified targets.

        Executes SSO landscape analysis by creating appropriate tasks and waiting
        for their completion. Supports single domain and multi-domain analysis.

        Args:
            list_id (Optional[str]): Identifier of domain list for multi-domain analysis.
            domain (Optional[str]): Single domain to analyze.

        Returns:
            list[str]: List of created task Ids

        Raises:
            RuntimeError: If neither or both list_id and domain are provided or if task creation fails.
        """
        logging.info(
            f"Starting landscape analysis (list_id: {list_id}, domain: {domain})",
            extra={"list_id": list_id, "domain": domain},
        )

        if (not (list_id or domain)) or (list_id and domain):
            raise RuntimeError(
                "Must specify exactly one of the following: list_id, task_id, scan_id"
            )

        # Create a landscape task depending on the fields
        res = None
        domain_to_scan = []
        if list_id:
            domain_to_scan.extend(self.read_list(list_id=list_id, list_offset=self._list_offset, list_limit=self._list_limit))
            logging.info(
                f"Loaded {len(domain_to_scan)} domains from list {list_id}...",
                extra={"list_id": list_id, "domain_count": len(domain_to_scan)},
            )
        if domain:
            domain_to_scan.append(domain)
            logging.info(
                f"Creating landscape task using domain={domain}...",
                extra={"domain": domain}
            )

        tasks = []
        for d in domain_to_scan:
            logging.debug(
                f"Creating landscape task for domain: {d}", extra={"domain": d}
            )
            res = self.create_task("landscape", target=d)

            if not res:
                raise RuntimeError("Error Creating task")

            if not res.get("data"):
                raise RuntimeError("Error while assigning a task_id")

            tasks.extend(res.get("data", []))
            logging.info(
                f"Landscape task created for domain {d}: {res.get('data', [])}",
                extra={"domain": d, "task_ids": res.get("data", [])},
            )

        logging.info(
            f"Created {len(tasks)} landscape analysis tasks: {tasks}",
            extra={"total_tasks": len(tasks), "task_ids": tasks},
        )

        return tasks

    def login_trace_analysis(
        self,
        task_id: str,
        idp_username: str,
        idp_password: str,
    ) -> int:
        """
        Perform login trace analysis for a landscape analysis task.

        Args:
            task_id (str): Task Id of the landscape analysis whose IdPs will be inspected.
            idp_username (str): Username used for performing login traces.
            idp_password (str): Password used for performing login traces.

        Returns:
            int: Number of recognized GOOGLE IdPs associated to the landscape_task.
        """
        logging.info(
            f"Starting login trace analysis for task {task_id} (username: {idp_username})",
            extra={"task_id": task_id, "idp_username": idp_username},
        )

        # Fetch the landscape task
        get_task = {
            "task_config.task_timestamp_request_sent": {"$gte": self._start_timestamp},
            "task_config.task_id": task_id,
        }

        res = self.admin_query_db(
            collection="landscape_analysis_tres",
            method="find_one",
            query=get_task,
        )
        landscape = res.get("data")

        if not landscape:
            logging.error(
                f"Landscape task not found: {task_id}", extra={"task_id": task_id}
            )
            return 0

        recognized_idps = landscape.get("landscape_analysis_result", {}).get("recognized_idps", [])
        domain = landscape.get("domain")

        logging.info(
            f"Retrieved landscape task {task_id} for domain {domain} with {len(recognized_idps)} IDPs",
            extra={
                "task_id": task_id,
                "domain": domain,
                "total_idps": len(recognized_idps),
            },
        )

        # Create login_trace tasks only if IDPs available
        if recognized_idps:
            self.create_task(
                "login_trace",
                target=task_id,
                idp_username=idp_username,
                idp_password=idp_password,
            )
            logging.info(
                f"Login trace task created for {task_id} with {len(recognized_idps)} IDPs",
                extra={"task_id": task_id, "idp_count": len(recognized_idps)},
            )
        else:
            logging.warning(
                f"No IdPs found for domain {domain} (task: {task_id})",
                extra={"task_id": task_id, "domain": domain},
            )

        google_count = 0
        for idp in recognized_idps:
            if idp.get("idp_name") == "GOOGLE":
                google_count += 1

        logging.info(
            f"IDP recognition for task {task_id}: {google_count} GOOGLE IDPs out of {len(recognized_idps)} total IdPs",
            extra={
                "task_id": task_id,
                "google_idp_count": google_count,
                "total_idps": len(recognized_idps),
            }
        )

        return google_count

    def rescan_analysis(self, scan_id: str) -> str:
        """
        Initiates a rescan task for the specified scan ID.

        Args:
            scan_id (str): The ID of the scan to rescan.

        Returns:
            str: The task ID of the newly created rescan task.
        """

        logging.info(f"Initiating rescan analysis for scan {scan_id}", extra={"scan_id": scan_id})

        res = self.create_task("rescan", target=scan_id)
        ret = res.get("data")

        if not ret:
            raise RuntimeError(
                f"Error while receiving response from rescan task for {scan_id}"
            )

        logging.info(
            f"Rescan task created: {scan_id} -> {ret[0]}",
            extra={"scan_id": scan_id, "new_task_id": ret[0]}
        )

        return ret[0]

    def gather_session_storage(
        self,
        list_id: Optional[str] = None,
        list_path: Optional[Union[Path, str]] = None,
        domain: Optional[str] = None,
        idp_username: str = "",
        idp_password: str = "",
        retries: int = 3,
    ) -> List[Tuple[str, str]]:
        """
        Performs landscape analysis on a list of domains or on a single domain, monitors task progress,
        and collects session storage results.

        Args:
            list_id (Optional[str]): Optional Id of the list to analyze.
            list_path (Optional[Union[Path, str]]): Optional path to a list file to upload.
            domain (Optional[str]): Optional specific domain to analyze.
            idp_username (str): Username for login trace analysis.
            idp_password (str): Password for login trace analysis.
            retries (int): Maximum number of rescan attempts per task.

        Returns:
            list[Tuple[str, str]]: List of collected session storage items.
        """


        logging.info(
            f"Starting session storage gathering (list_id: {list_id}, domain: {domain}, max_retries: {retries})",
            extra={
                "list_id": list_id,
                "list_path": str(list_path) if list_path else None,
                "domain": domain,
                "max_retries": retries
            }
        )

        # upload a new list
        if list_path and list_id:
            logging.info(
                f"Uploading list file: {list_path} (list_id: {list_id})",
                extra={"list_id": list_id, "list_path": str(list_path)}
            )
            self._upload_if_required(list_id, list_path)

        tasks = self.landscape_analysis(
            list_id=list_id,
            domain=domain,
        )

        # add each task to the struct
        for task_id in tasks:
            self._wait_struct.add_item(task_id, Status.WAITING_LANDSCAPE)
            logging.debug(
                f"Added task {task_id} to wait structure (status: WAITING_LANDSCAPE)",
                extra={"task_id": task_id, "initial_status": Status.WAITING_LANDSCAPE}
            )

        logging.info(
            f"Beginning task status monitoring for {len(tasks)} tasks: {tasks}",
            extra={"task_count": len(tasks), "task_ids": tasks}
        )

        self.__update_tasks_status(
            idp_username=idp_username,
            idp_password=idp_password,
            sleep_time=30,
            retries=retries,
        )

        return self._collect_storages()

    def _collect_storages(self) -> List[Tuple[str, str]]:
        """
        Collects session storage items from all tasks currently in the WaitStruct.

        Returns:
            list[Tuple[str, str]]: All collected storage items from active tasks.
        """

        storage = []
        for id in self._wait_struct.get_items().keys():
            task_storage = self._wait_struct.get_storages(id)
            storage.extend(task_storage)
            logging.debug(
                f"Collected {len(task_storage)} storage items for task {id}",
                extra={"task_id": id, "storage_count": len(task_storage)}
            )

        logging.info(
            f"Session storage gathering completed: {len(storage)} total items collected",
            extra={"total_storage_items": len(storage), "storage_items": storage}
        )

        return storage

    def resume_landscape(
        self, list_id: str, idp_username: str, idp_password: str, retries: int = 3
    ) -> List[Tuple[str, str]]:
        """
        Resumes or initiates landscape analysis for domains in a list, handles rescans,
        monitors task statuses, and collects session storage.

        Args:
            list_id (str): ID of the list containing domains to analyze.
            idp_username (str): Username for IDP authentication during login traces.
            idp_password (str): Password for IDP authentication during login traces.
            retries (int): Maximum number of rescans per domain.

        Returns:
            list[Tuple[str, str]]: Collected session storage items after completing or resuming tasks.
        """

        domains = self.read_list(list_id, self._list_offset, self._list_limit)
        tasks_to_resume = []

        logging.info(f"Resuming landscape analysis for {len(domains)} domains",
                 extra={"list_id": list_id, "retries": retries})


        # If there is a login_trace associated that resulted in a positive login, exclude from the list
        for d in domains:
            res = self.admin_query_db("login_trace_anlysis_tres", "find_all", {"domain": d}).get("data", [])
            for doc in res:
                if doc.get("login_trace_analysis_result", {}).get("idp_login_response"):
                    domains.remove(d)
                    break

        # Search for the domains that don't have enough rescans and populate WaitStruct
        for d in domains:
            res = self.admin_query_db("landscape_analysis_tres", "find_all", {"domain": d}).get("data", [])
            scan_id = ""
            landscape_num = len(res)

            logging.debug(f"Domain {d} has {landscape_num} landscape analysis documents",
                      extra={"domain": d, "landscape_num": landscape_num})

            if landscape_num >= retries:
                logging.debug(f"No action needed for domain {d}", extra={"domain": d, "landscape_num": landscape_num})
                continue

            for doc in res:
                scan_config = doc.get("scan_config", {})

                if scan_config.get("scan_type") == "single":
                    scan_id = scan_config.get("scan_id", "")
                    logging.debug(f"Found single scan for domain {d}: scan_id={scan_id}",
                              extra={"domain": d, "scan_id": scan_id})



            # If at least the first landscape-analysis is already completed for domain d
            if  landscape_num > 0:
                task_id = self.rescan_analysis(scan_id=scan_id)
                self._wait_struct.add_item(task_id,  Status.WAITING_RESCAN)
                self._wait_struct.set_start_scan_id(task_id, scan_id)
                self._wait_struct.set_rescan_iter(task_id, landscape_num-1)
                tasks_to_resume.append(task_id)

                logging.info(f"Scheduled rescan for domain {d}",
                         extra={"domain": d, "task_id": task_id,
                                "rescan_iter": landscape_num + 1})

            # If there is no landscape-analysis for domain d
            elif landscape_num == 0:
                task_id = self.landscape_analysis(domain=d)
                self._wait_struct.add_item(task_id[0], Status.WAITING_LANDSCAPE)
                tasks_to_resume.extend(task_id)

                logging.info(f"Started new landscape analysis for domain {d}",
                         extra={"domain": d, "task_ids": task_id})

            time.sleep(0.1)

        logging.info("Updating task statuses after scheduling",
                 extra={"task_count": len(tasks_to_resume)})
        self.__update_tasks_status(idp_username, idp_password, sleep_time=60)

        return self._collect_storages()

    def failed_login_domains(self) -> List[str]:
        """
        Identifies domains where login-trace-analysis did not produce valid responses.
        Returns:
            list[str]: Domains that failed to produce login responses.
        """
        failed_domains = []
        collection = self.get_collection("login_trace_analysis_tres")

        pipeline = [
            {
                "$group": {
                    "_id": "$domain",
                    "count_non_null": {
                        "$sum": {
                            "$cond": [
                                {
                                    "$ne": [
                                        {"$ifNull": ["$login_trace_analysis_result.idp_login_response", None]},
                                        None
                                    ]
                                },
                                1,
                                0,
                            ]
                        }
                    }
                }
            },
            {
                "$match": {
                    "count_non_null": 0
                }
            }
        ]

        result = list(collection.aggregate(pipeline))
        failed_domains.extend([r.get("_id") for r in result])

        return failed_domains

