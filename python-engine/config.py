import os

# flask
PORT = 5000
DEBUG = True

# mysql - XAMPP defaults
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': '',
    'database': 'netshield',
    'port': 3306
}

# scanner defaults
DEFAULT_THREAD_COUNT = 10
DEFAULT_TIMEOUT = 1.5  # seconds per port
DEFAULT_PORT_RANGE = (1, 1024)
MAX_PORT_RANGE = 65535

# hibp api
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"

# paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, 'data')
