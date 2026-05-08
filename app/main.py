from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import secrets

from app.database import engine, get_db, Base
from app.models import User, Role, AuthToken
from app.schemas import UserRegister, UserLogin, UserUpdate
from app.dependencies import get_current_user, PermissionChecker, security_scheme
from passlib.hash import bcrypt

app = FastAPI(
    title="Система аутентификации",
    description="Собственная система аутентификации и авторизации",
    version="1.0.0"
)

@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)

# ========== АУТЕНТИФИКАЦИЯ ==========

@app.post("/api/auth/register", tags=["Аутентификация"])
def register(user_data: UserRegister, db: Session = Depends(get_db)):
    if user_data.password != user_data.password_confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Пароли не совпадают"
        )
    
    existing_user = db.query(User).filter(User.email == user_data.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Пользователь с таким email уже существует"
        )
    
    user = User(
        email=user_data.email,
        hashed_password=bcrypt.hash(user_data.password[:72]),
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        is_active=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    
    user_role = db.query(Role).filter(Role.name == "user").first()
    if user_role:
        user.roles.append(user_role)
        db.commit()
    
    return {
        "message": "Пользователь успешно зарегистрирован",
        "user_id": user.id,
        "email": user.email
    }

@app.post("/api/auth/login", tags=["Аутентификация"])
def login(credentials: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == credentials.email).first()
    
    if not user or not bcrypt.verify(credentials.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный email или пароль"
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Аккаунт деактивирован. Обратитесь к администратору."
        )
    
    token = AuthToken(
        token=secrets.token_urlsafe(64),
        user_id=user.id,
        expires_at=datetime.utcnow() + timedelta(days=7)
    )
    db.add(token)
    db.commit()
    
    roles = [role.name for role in user.roles]
    
    return {
        "access_token": token.token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "roles": roles
        }
    }

@app.post("/api/auth/logout", tags=["Аутентификация"])
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db)
):
    token = db.query(AuthToken).filter(
        AuthToken.token == credentials.credentials
    ).first()
    
    if token:
        db.delete(token)
        db.commit()
    
    return {"message": "Вы успешно вышли из системы"}

# ========== ПРОФИЛЬ ==========

@app.get("/api/profile", tags=["Профиль"])
def get_profile(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "email": current_user.email,
        "first_name": current_user.first_name,
        "last_name": current_user.last_name,
        "is_active": current_user.is_active,
        "roles": [role.name for role in current_user.roles],
        "created_at": current_user.created_at
    }

@app.put("/api/profile", tags=["Профиль"])
def update_profile(
    updates: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if updates.first_name is not None:
        current_user.first_name = updates.first_name
    if updates.last_name is not None:
        current_user.last_name = updates.last_name
    
    db.commit()
    db.refresh(current_user)
    
    return {
        "message": "Профиль обновлен",
        "user": {
            "id": current_user.id,
            "email": current_user.email,
            "first_name": current_user.first_name,
            "last_name": current_user.last_name
        }
    }

@app.delete("/api/profile", tags=["Профиль"])
def delete_profile(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    current_user.is_active = False
    db.query(AuthToken).filter(AuthToken.user_id == current_user.id).delete()
    db.commit()
    
    return {"message": "Аккаунт деактивирован. Данные сохранены в системе."}

# ========== ЗАЩИЩЕННЫЕ РЕСУРСЫ ==========

@app.get("/api/documents", tags=["Документы"])
def get_documents(
    current_user: User = Depends(PermissionChecker('documents', 'read'))
):
    return {
        "documents": [
            {"id": 1, "title": "Важный документ", "author": "Иван Петров"},
            {"id": 2, "title": "Отчет за месяц", "author": "Мария Иванова"},
        ],
        "access_granted_to": current_user.email
    }

@app.post("/api/documents", tags=["Документы"])
def create_document(
    current_user: User = Depends(PermissionChecker('documents', 'create'))
):
    return {
        "message": "Документ успешно создан",
        "created_by": current_user.email
    }

@app.get("/api/admin/users", tags=["Администрирование"])
def admin_get_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(PermissionChecker('users', 'read'))
):
    users = db.query(User).all()
    return {
        "total": len(users),
        "users": [
            {
                "id": user.id,
                "email": user.email,
                "first_name": user.first_name,
                "last_name": user.last_name,
                "is_active": user.is_active,
                "roles": [role.name for role in user.roles],
                "created_at": user.created_at
            }
            for user in users
        ]
    }

@app.get("/", tags=["Система"])
def root():
    return {
        "message": "Система аутентификации работает",
        "docs": "Документация API доступна по адресу /docs"
    }