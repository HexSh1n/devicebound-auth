from pydantic import BaseModel, EmailStr, Field

class RegisterRequest(BaseModel):
    email: EmailStr
    password:str = Field(min_length=8, max_length=128)

class LoginRequest(BaseModel):
    email:EmailStr
    password: str = Field(min_length=1, max_length=128)

class RefreshRequest(BaseModel):
    refresh_token: str

class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class SessionResponse(BaseModel):
    id: int
    family_id: str
    user_agent: str
    ip_address: str
    expires_at: str
    created_at: str

class UserResponse(BaseModel):
    id: int
    role: str
    email: EmailStr