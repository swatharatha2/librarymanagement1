CREATE DATABASE IF NOT EXISTS library_management CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE library_management;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(190) NOT NULL,
  password VARCHAR(255) NOT NULL,
  role ENUM('admin','student') NOT NULL DEFAULT 'student',
  student_id INT UNSIGNED NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB;

-- Migration for databases created before role-based student accounts were added.
SET @role_exists = (
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema='library_management' AND table_name='users' AND column_name='role'
);
SET @sql = IF(@role_exists=0,
  "ALTER TABLE users ADD COLUMN role ENUM('admin','student') NOT NULL DEFAULT 'student'",
  'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @student_id_exists = (
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema='library_management' AND table_name='users' AND column_name='student_id'
);
SET @sql = IF(@student_id_exists=0,
  'ALTER TABLE users ADD COLUMN student_id INT UNSIGNED NULL',
  'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  title VARCHAR(200) NOT NULL,
  author VARCHAR(150) NOT NULL,
  isbn VARCHAR(30) NULL,
  category VARCHAR(100) NULL,
  quantity INT UNSIGNED NOT NULL DEFAULT 1,
  available INT UNSIGNED NOT NULL DEFAULT 1,
  description TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_books_isbn (isbn),
  CONSTRAINT chk_books_inventory CHECK (available <= quantity)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS students (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(150) NOT NULL,
  student_number VARCHAR(50) NOT NULL,
  email VARCHAR(190) NULL,
  phone VARCHAR(30) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_students_number (student_number),
  UNIQUE KEY uq_students_email (email)
) ENGINE=InnoDB;

ALTER TABLE users MODIFY role ENUM('admin','student') NOT NULL DEFAULT 'student';
ALTER TABLE users MODIFY student_id INT UNSIGNED NULL;
UPDATE users SET role='admin' WHERE email='admin@library.local';

SET @fk_exists = (
  SELECT COUNT(*) FROM information_schema.table_constraints
  WHERE constraint_schema='library_management' AND table_name='users' AND constraint_name='fk_users_student'
);
SET @sql = IF(@fk_exists=0,
  'ALTER TABLE users ADD CONSTRAINT fk_users_student FOREIGN KEY (student_id) REFERENCES students(id)',
  'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS issue_books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  book_id INT UNSIGNED NOT NULL,
  student_id INT UNSIGNED NOT NULL,
  issue_date DATE NOT NULL,
  due_date DATE NOT NULL,
  status ENUM('issued','returned') NOT NULL DEFAULT 'issued',
  returned_at TIMESTAMP NULL DEFAULT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  CONSTRAINT fk_issue_book FOREIGN KEY (book_id) REFERENCES books(id),
  CONSTRAINT fk_issue_student FOREIGN KEY (student_id) REFERENCES students(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS return_books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  issue_id INT UNSIGNED NOT NULL,
  return_date DATE NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_return_issue (issue_id),
  CONSTRAINT fk_return_issue FOREIGN KEY (issue_id) REFERENCES issue_books(id)
) ENGINE=InnoDB;

INSERT IGNORE INTO users (name,email,password,role) VALUES
('Library Admin','admin@library.local','scrypt:32768:8:1$hgbVFCFEhha54ftF$9fd0a48611e1163ac7c1bc46e30c0be0cb77fbb1bf5b8950fc6b9420d8bdcc4d6344860a89d1ec803ccf61f4add882e14fb94f013a0e4bea12d7535b5a4a0660','admin');
-- The password for this seed account is admin123.

INSERT IGNORE INTO books (title,author,isbn,category,quantity,available,description) VALUES
('The Pragmatic Programmer','Andrew Hunt and David Thomas','9780135957059','Technology',3,3,'Practical software craftsmanship'),
('Clean Code','Robert C. Martin','9780132350884','Technology',2,2,'A handbook of agile software craftsmanship'),
('The Alchemist','Paulo Coelho','9780061122415','Fiction',4,4,'A story about following dreams'),
('A Brief History of Time','Stephen Hawking','9780553380163','Science',2,2,'A tour of cosmology'),
('To Kill a Mockingbird','Harper Lee','9780061120084','Fiction',3,3,'A novel of justice and childhood');

INSERT IGNORE INTO students (name,student_number,email,phone) VALUES
('Aarav Sharma','STU-1001','aarav@example.com','555-0101'),
('Mia Davis','STU-1002','mia@example.com','555-0102'),
('Noah Wilson','STU-1003','noah@example.com','555-0103');

CREATE TABLE IF NOT EXISTS reservations (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  student_id INT UNSIGNED NOT NULL,
  book_id INT UNSIGNED NOT NULL,
  status ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_reservations_student_status (student_id,status),
  KEY idx_reservations_book_status (book_id,status),
  UNIQUE KEY uq_reservation_student_book_status (student_id,book_id,status),
  CONSTRAINT fk_reservation_student FOREIGN KEY (student_id) REFERENCES students(id),
  CONSTRAINT fk_reservation_book FOREIGN KEY (book_id) REFERENCES books(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  event VARCHAR(64) NOT NULL,
  details VARCHAR(255) NULL,
  user_id INT UNSIGNED NULL,
  ip_address VARCHAR(45) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_security_logs_event_created (event,created_at),
  CONSTRAINT fk_security_log_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;
