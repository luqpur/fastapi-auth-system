from sqlalchemy import Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from database import Base

class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    password_hash = Column(String) 
    
    first_name = Column(String)
    last_name = Column(String)
    middle_name = Column(String, nullable=True) 
    
    is_active = Column(Boolean, default=True) 
    
    role_id = Column(Integer, ForeignKey("roles.id"))
    role = relationship("Role")

class BusinessElement(Base):
    __tablename__ = "business_elements"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)


class AccessRoleRule(Base):
    __tablename__ = "access_roles_rules"

    id = Column(Integer, primary_key=True, index=True)
    
    role_id = Column(Integer, ForeignKey("roles.id"))
    element_id = Column(Integer, ForeignKey("business_elements.id"))

    read_permission = Column(Boolean, default=False)       
    read_all_permission = Column(Boolean, default=False)   
    
    create_permission = Column(Boolean, default=False)     
    
    update_permission = Column(Boolean, default=False)     
    update_all_permission = Column(Boolean, default=False) 
    
    delete_permission = Column(Boolean, default=False)     
    delete_all_permission = Column(Boolean, default=False) 

    role = relationship("Role")
    element = relationship("BusinessElement")