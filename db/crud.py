from sqlalchemy.orm import Session
from . import models, schemas

import secrets
from passlib.context import CryptContext

def create_author(db: Session, author: schemas.AuthorCreate):
    db_author = models.Author(
        name=author.name)
    db.add(db_author)
    db.commit()
    db.refresh(db_author)
    return db_author


def create_author_book(db: Session, book: schemas.BookCreate, author_id: int):
    db_book = models.Book(**book.dict(), author_id=author_id)
    db.add(db_book)
    db.commit()
    db.refresh(db_book)
    return db_book

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_user(db: Session, login: str):
    return db.query(models.User).filter(models.User.login == login).first()


def create_user(db: Session, user: schemas.UserCreate, rights: str = "user"):
    salt = secrets.token_hex(16)
    # Хешуємо пароль разом із сіллю
    hashed_password = pwd_context.hash(user.password + salt)

    db_user = models.User(login=user.login, hashed_password=hashed_password, salt=salt, rights=rights)
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user


def authenticate_user(db: Session, login: str, password: str):
    user = get_user(db, login)
    if not user:
        return False
    # Перевіряємо введений пароль + сіль проти збереженого хешу
    if not pwd_context.verify(password + user.salt, user.hashed_password):
        return False
    return user