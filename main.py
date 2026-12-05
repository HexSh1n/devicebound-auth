from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException, status
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jwt import InvalidTokenError
import security
import datetime
from schemas import *
import db

@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init()
    yield

app = FastAPI(title="Dual Token Auth Service", lifespan=lifespan)
bearer_scheme = HTTPBearer()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    try:
        user = security.check_token(credentials.credentials)
    except InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return user

@app.post('/auth/login', response_model=TokenPairResponse)
async def login(data: LoginRequest, request: Request):
    user = await db.get_user_by_email(data.email)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='Invalid credentials')
    check = security.verify_password(user['password_hash'], data.password)
    if not check:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='Invalid credentials')
    access_token = security.create_access_token(str(user['id']), user['role'])
    raw_refresh = security.generate_refresh_token()
    refresh_token = security.hash_token(raw_refresh)
    token_id = await db.create_refresh_token(user['id'], refresh_token, request.headers.get("user-agent", "unknown"), ip_address=request.client.host if request.client else "unknown")
    return {"access_token": access_token, "refresh_token": raw_refresh, "token_type": "bearer"}

@app.post('/auth/register', response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(data: RegisterRequest):
    hash_password = security.hash_password(data.password)
    id = await db.create_user(data.email, hash_password, 'user')
    if id:
        return {"id": id, "email": data.email, "role": "user"}
    else:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail='Email already in use')

@app.post('/auth/refresh', response_model=TokenPairResponse)
async def refresh(data: RefreshRequest, request: Request):
    token_hash = security.hash_token(data.refresh_token)
    stored = await db.get_token_by_hash(token_hash)
    
    if not stored:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get('user-agent', 'unknown')

    if stored['is_revoked'] == 1:
        await db.revoke_all(stored['user_id'])
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='Already revoked')
    
    if datetime.datetime.now(datetime.timezone.utc) > datetime.datetime.fromisoformat(stored['expires_at']):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    
    if ip != stored['ip_address'] or user_agent != stored['user_agent']:
        await db.revoke_token(stored["id"], stored["user_id"])
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    
    raw_refresh = security.generate_refresh_token()
    new_hash = security.hash_token(raw_refresh)
    new_id = await db.rotate_refresh_token(stored['user_id'], stored['family_id'], new_hash,
                                  user_agent, ip, stored['id'])
    if new_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    user = await db.get_user_by_id(stored['user_id'])
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    
    new_access = security.create_access_token(str(user['id']), user['role'])
    return {"access_token": new_access, "refresh_token": raw_refresh, 'token_type': 'bearer'}

@app.get('/auth/sessions', response_model=list[SessionResponse])
async def get_sessions(current_user: dict = Depends(get_current_user)):
    user_id = int(current_user['sub'])
    sessions = await db.get_all_sessions(user_id)
    return sessions

@app.delete('/auth/sessions/{session_id}')
async def delete_session(session_id: int, current_user: dict = Depends(get_current_user)):
    delete = await db.revoke_token(session_id, int(current_user['sub']))
    if not delete:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return {'deleted': True}

@app.post('/auth/logout')
async def logout(data: RefreshRequest):
    token = await db.get_token_by_hash(security.hash_token(data.refresh_token))
    if token is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED)
    
    check = await db.revoke_token(token['id'], token['user_id'])
    if not check:
        raise HTTPException(status.HTTP_409_CONFLICT)
    
    return {'logout': True}

@app.delete('/auth/sessions')
async def delete_all_sessions(current_user: dict = Depends(dependency=get_current_user)):
    check = await db.revoke_all(int(current_user['sub']))
    if not check:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return {'deleted': check}