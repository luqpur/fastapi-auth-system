from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
from database import engine, Base, get_db
import models, schemas, auth
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import jwt

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Auth System API")

@app.post("/register", response_model=schemas.UserResponse)
def register_user(user_data: schemas.UserCreate, db: Session = Depends(get_db)):
    
    existing_user = db.query(models.User).filter(models.User.email == user_data.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Пользователь с таким email уже существует"
        )

    hashed_password = auth.get_password_hash(user_data.password)
    new_user = models.User(
        email=user_data.email,
        password_hash=hashed_password,
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        middle_name=user_data.middle_name
    )

    db.add(new_user)
    db.commit()  
    db.refresh(new_user) 
    return new_user

@app.post("/login", response_model=schemas.Token)
def login_user(user_credentials: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    
    user = db.query(models.User).filter(models.User.email == user_credentials.username).first()
    
    if not user or not auth.verify_password(user_credentials.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный email или пароль"
        )

    access_token = auth.create_access_token(data={"sub": str(user.id)})

    return {"access_token": access_token, "token_type": "bearer"}

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Не удалось проверить учетные данные",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
        
    user = db.query(models.User).filter(models.User.id == int(user_id)).first()
    if user is None:
        raise credentials_exception
        
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Этот аккаунт деактивирован")
        
    return user

def check_permissions(element_name: str, required_permission: str):
    def permission_dependency(
        current_user: models.User = Depends(get_current_user),
        db: Session = Depends(get_db)
    ):
        if not current_user.role_id:
            raise HTTPException(status_code=403, detail="У вас нет роли")

        element = db.query(models.BusinessElement).filter(models.BusinessElement.name == element_name).first()
        if not element:
            raise HTTPException(status_code=404, detail=f"Ресурс '{element_name}' не найден в системе")

        rule = db.query(models.AccessRoleRule).filter(
            models.AccessRoleRule.role_id == current_user.role_id,
            models.AccessRoleRule.element_id == element.id
        ).first()

        if not rule:
            raise HTTPException(status_code=403, detail="У вашей роли нет никаких прав на этот ресурс")

        has_permission = getattr(rule, required_permission, False)
        
        if not has_permission:
            raise HTTPException(status_code=403, detail="Недостаточно прав для выполнения этого действия")

        return current_user
        
    return permission_dependency

@app.post("/init-data")
def initialize_database_data(db: Session = Depends(get_db)):
    
    if db.query(models.Role).first():
        return {"message": "База данных уже заполнена!"}

    admin_role = models.Role(name="Admin")
    user_role = models.Role(name="User")
    db.add_all([admin_role, user_role])
    db.commit()

    users_element = models.BusinessElement(name="users")
    products_element = models.BusinessElement(name="products")
    db.add_all([users_element, products_element])
    db.commit()

    admin_users_rule = models.AccessRoleRule(
        role_id=admin_role.id,
        element_id=users_element.id,
        read_all_permission=True,
        create_permission=True,
        update_all_permission=True,
        delete_all_permission=True
    )
    
    user_users_rule = models.AccessRoleRule(
        role_id=user_role.id,
        element_id=users_element.id,
        read_permission=True, 
        delete_all_permission=False 
    )

    db.add_all([admin_users_rule, user_users_rule])
    db.commit()

    return {"message": "Роли, ресурсы и правила успешно созданы!"}

@app.get("/users/me", response_model=schemas.UserResponse)
def read_users_me(current_user: models.User = Depends(get_current_user)):
    return current_user

@app.get("/users/all", response_model=list[schemas.UserResponse])
def get_all_users(
    current_user: models.User = Depends(check_permissions(element_name="users", required_permission="read_all_permission")),
    db: Session = Depends(get_db)
):
    users = db.query(models.User).all()
    return users

@app.put("/users/me", response_model=schemas.UserResponse)
def update_user_me(
    first_name: str, 
    last_name: str, 
    middle_name: str = None, 
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    current_user.first_name = first_name
    current_user.last_name = last_name
    current_user.middle_name = middle_name
    
    db.commit()
    db.refresh(current_user)
    return current_user

@app.delete("/users/me")
def deactivate_user_me(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    current_user.is_active = False
    db.commit()
    return {"message": "Ваш аккаунт успешно удален (деактивирован)."}

@app.post("/logout")
def logout_user(current_user: models.User = Depends(get_current_user)):
    return {"message": "Вы успешно вышли из системы."}

@app.get("/products")
def get_mock_products(
    current_user: models.User = Depends(check_permissions(element_name="products", required_permission="read_permission"))
):
    return [
        {"id": 1, "name": "Ноутбук Apple MacBook", "price": 250000},
        {"id": 2, "name": "Кофемашина", "price": 45000},
        {"id": 3, "name": "Умная колонка", "price": 15000}
    ]

@app.get("/admin/rules")
def get_all_rules(
    current_user: models.User = Depends(get_current_user), 
    db: Session = Depends(get_db)
):
    if current_user.role_id != 1:
        raise HTTPException(status_code=403, detail="Доступ разрешен только администраторам системы")
    
    rules = db.query(models.AccessRoleRule).all()
    return rules

@app.post("/admin/rules")
def update_role_permission(
    rule_data: schemas.RuleUpdate, 
    current_user: models.User = Depends(get_current_user), 
    db: Session = Depends(get_db)
):
    if current_user.role_id != 1:
        raise HTTPException(status_code=403, detail="Доступ разрешен только администраторам системы")

    rule = db.query(models.AccessRoleRule).filter(
        models.AccessRoleRule.role_id == rule_data.role_id,
        models.AccessRoleRule.element_id == rule_data.element_id
    ).first()

    if not rule:
        rule = models.AccessRoleRule(
            role_id=rule_data.role_id,
            element_id=rule_data.element_id
        )
        db.add(rule)

    rule.read_permission = rule_data.read_permission
    rule.read_all_permission = rule_data.read_all_permission
    rule.create_permission = rule_data.create_permission
    rule.update_permission = rule_data.update_permission
    rule.update_all_permission = rule_data.update_all_permission
    rule.delete_permission = rule_data.delete_permission
    rule.delete_all_permission = rule_data.delete_all_permission

    db.commit()
    return {"message": "Права доступа успешно обновлены.", "rule_id": rule.id}