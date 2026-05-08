from app.database import SessionLocal, engine, Base
from app.models import User, Role, Resource, Action, Permission
from passlib.hash import bcrypt

def seed_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    
    try:
        print("🌱 Создаем начальные данные...")
        
        resources = {}
        for name, desc in [
            ('documents', 'Документы'),
            ('users', 'Пользователи'),
            ('reports', 'Отчеты'),
            ('profile', 'Профиль')
        ]:
            resource = Resource(name=name, description=desc)
            db.add(resource)
            resources[name] = resource
        
        actions = {}
        for action_name in ['create', 'read', 'update', 'delete']:
            action = Action(name=action_name)
            db.add(action)
            actions[action_name] = action
        
        db.commit()
        
        permissions = {}
        for res_name, resource in resources.items():
            for act_name, action in actions.items():
                perm_name = f"{res_name}:{act_name}"
                permission = Permission(
                    name=perm_name,
                    resource_id=resource.id,
                    action_id=action.id
                )
                db.add(permission)
                permissions[perm_name] = permission
        
        db.commit()
        
        admin_role = Role(name='admin', description='Администратор')
        user_role = Role(name='user', description='Пользователь')
        
        db.add_all([admin_role, user_role])
        db.commit()
        
        for perm in permissions.values():
            admin_role.permissions.append(perm)
        
        for perm_name in ['profile:read', 'profile:update', 'documents:read', 'documents:create', 'reports:read']:
            if perm_name in permissions:
                user_role.permissions.append(permissions[perm_name])
        
        db.commit()
        
        # Пароли: admin123 и user123
        admin_user = User(
            email='admin@example.com',
            hashed_password=bcrypt.hash("admin123"),
            first_name='Админ',
            is_active=True
        )
        
        regular_user = User(
            email='user@example.com',
            hashed_password=bcrypt.hash("user123"),
            first_name='Иван',
            last_name='Петров',
            is_active=True
        )
        
        db.add_all([admin_user, regular_user])
        db.commit()
        
        admin_user.roles.append(admin_role)
        regular_user.roles.append(user_role)
        db.commit()
        
        print("✅ Готово!")
        print("admin@example.com / admin123")
        print("user@example.com / user123")
        
    except Exception as e:
        print(f"❌ Ошибка: {e}")
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    seed_database()