#!/usr/bin/env python3
"""
logging_setup.py - Configure logging to both console and file.
"""

import logging
import sys
from typing import Optional
import os

from config import get_host_data_files


def setup_logging(log_file: Optional[str] = None) -> logging.Logger:
    """
    Setup logging to both console (stdout) and file.
    
    Args:
        log_file: Path to log file. If None, uses LOG_FILE from config.
    
    Returns:
        Configured logger instance.
    """
    if log_file is None:
        # Get log file from config
        try:
            host_files = get_host_data_files()
            log_file = host_files["log"]
        except RuntimeError:
            # If host not set, use a default log file
            log_file = "execution.log"
    
    # Ensure parent directory exists
    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    
    # Create logger
    logger = logging.getLogger("jwt_crawler")
    logger.setLevel(logging.DEBUG)
    
    # Remove any existing handlers to avoid duplicates
    logger.handlers.clear()
    
    # Create formatters
    formatter = logging.Formatter(
        fmt="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    
    # File handler
    file_handler = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    
    # Console handler (stdout)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    # Prevent propagation to root logger
    logger.propagate = False
    
    return logger


def get_logger() -> logging.Logger:
    """Get the configured logger instance."""
    return logging.getLogger("jwt_crawler")
