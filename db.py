from config import settings
import aiosqlite
from datetime import datetime, timezone, timedelta
import uuid

async def init():
    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute("PRAGMA foreign_keys = ON")
        await db.execute("""CREATE TABLE IF NOT EXISTS users (
                      id INTEGER PRIMARY KEY NOT NULL,
                      email TEXT UNIQUE NOT NULL,
                      password_hash TEXT NOT NULL,
                      role TEXT NOT NULL,
                      created_at TEXT NOT NULL)""")
        await db.execute("""CREATE TABLE IF NOT EXISTS refresh_tokens(
                      id INTEGER PRIMARY KEY NOT NULL,
                      user_id INTEGER NOT NULL,
                      family_id TEXT NOT NULL,
                      token_hash TEXT UNIQUE NOT NULL,
                      user_agent TEXT NOT NULL,
                      ip_address TEXT NOT NULL,
                      is_revoked INTEGER NOT NULL DEFAULT 0,
                      expires_at TEXT NOT NULL,
                      created_at TEXT NOT NULL,
                      FOREIGN KEY (user_id) REFERENCES users (id))""")
        await db.commit()

async def create_user(email, password_hash, role):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        try:
            async with db.execute("INSERT INTO users (email, password_hash, role, created_at) VALUES(?, ?, ?, ?)", 
                            (email.strip().lower(), password_hash, role, datetime.now(timezone.utc).isoformat())) as cursor:
                id = cursor.lastrowid
                await db.commit()
                return id
        except aiosqlite.IntegrityError:
            return None

async def get_user_by_id(uid: int):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM users WHERE id = ?", (uid,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None

async def get_user_by_email(email: str):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None

async def create_refresh_token(user_id: int, token_hash: str, user_agent:str , ip_address: str):
    family_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute("PRAGMA foreign_keys = ON")
        cursor = await db.execute("""INSERT INTO refresh_tokens (user_id, family_id, token_hash, user_agent, ip_address, expires_at, created_at)
                                     VALUES (?, ?, ?, ?, ?, ?, ?)""", 
                        (user_id, str(family_id), token_hash, user_agent, ip_address, exp.isoformat(), now.isoformat()))
        await db.commit()
        return cursor.lastrowid

async def rotate_refresh_token(user_id: int, family_id, token_hash: str, user_agent:str , ip_address: str, old_token_id: int):
    now = datetime.now(timezone.utc)
    exp = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    async with aiosqlite.connect(settings.DB_PATH, isolation_level=None) as db:
        await db.execute("PRAGMA foreign_keys = ON")
        await db.execute("BEGIN IMMEDIATE")
        try:
            update = await db.execute("UPDATE refresh_tokens SET is_revoked = 1 WHERE id = ? AND is_revoked = 0", (old_token_id,))
            if update.rowcount == 1:
                cursor = await db.execute("""INSERT INTO refresh_tokens (user_id, family_id, token_hash, user_agent, ip_address, expires_at, created_at)
                                             VALUES (?, ?, ?, ?, ?, ?, ?)""", 
                                (user_id, str(family_id), token_hash, user_agent, ip_address, exp.isoformat(), now.isoformat()))
                await db.execute("COMMIT")
                return cursor.lastrowid
            else:
                await db.execute('ROLLBACK')
                return None
        except:
            await db.execute('ROLLBACK')
            raise

async def get_token_by_hash(token_hash: str):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute('SELECT * FROM refresh_tokens WHERE token_hash = ?', (token_hash,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None

async def revoke_token(token_id: int, user_id: int):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        async with db.execute('UPDATE refresh_tokens SET is_revoked = 1 WHERE id = ? AND user_id = ? AND is_revoked = 0', (token_id, user_id)) as cursor:
            await db.commit()
            return cursor.rowcount > 0

async def revoke_all(user_id: int):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        async with db.execute('UPDATE refresh_tokens SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0', (user_id,)) as cursor:
            await db.commit()
            return cursor.rowcount > 0

async def get_all_sessions(user_id: int):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute('SELECT id, family_id, user_agent, ip_address, created_at, expires_at FROM refresh_tokens WHERE user_id = ? AND is_revoked = 0 AND expires_at > ?', (user_id, datetime.now(timezone.utc).isoformat())) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]
    