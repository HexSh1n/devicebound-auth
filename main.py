from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException, status
import security
from schemas import *
import db

@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init()
    yield

app = FastAPI(title="Dual Token Auth Service", lifespan=lifespan)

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
    