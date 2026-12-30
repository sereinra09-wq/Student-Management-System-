
CREATE DATABASE IF NOT EXISTS college_admission_tracking_db
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE college_admission_tracking_db;

CREATE TABLE IF NOT EXISTS users (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(255) NOT NULL UNIQUE,
  phone VARCHAR(25) DEFAULT '',
  course ENUM('MCA','MBA') NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('student','admin') NOT NULL DEFAULT 'student',
  category VARCHAR(20) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS documents (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  student_id INT NOT NULL,
  document_name VARCHAR(180) NOT NULL,
  has_document TINYINT(1) NOT NULL DEFAULT 0,
  file_name VARCHAR(255) DEFAULT '',
  due_date VARCHAR(10) DEFAULT '',
  review_status VARCHAR(10) NOT NULL DEFAULT 'Pending',
  admin_comment VARCHAR(500) NOT NULL DEFAULT '',
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_student_document (student_id, document_name),
  CONSTRAINT fk_documents_student FOREIGN KEY (student_id)
    REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
