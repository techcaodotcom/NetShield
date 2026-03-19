import pymysql
from config import DB_CONFIG

_connection = None

def get_connection():
    global _connection
    try:
        if _connection is None or not _connection.open:
            _connection = pymysql.connect(
                host=DB_CONFIG['host'],
                user=DB_CONFIG['user'],
                password=DB_CONFIG['password'],
                database=DB_CONFIG['database'],
                port=DB_CONFIG['port'],
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=True
            )
        return _connection
    except pymysql.Error as e:
        print(f"DB connection failed: {e}")
        return None

def close_connection():
    global _connection
    if _connection and _connection.open:
        _connection.close()
        _connection = None
