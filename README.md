# Secured Delegate Access Control

## Project Overview
Secured Delegate Access Control is a Java-based application designed to provide secure file sharing with controlled and temporary access permissions.

It allows users to upload files, grant access to other users, manage permissions, and track file activities.

## Features
- Secure User Registration and Login
- Password Hashing
- File Upload and Management
- Temporary File Access
- VIEW and DOWNLOAD Permissions
- Grant and Revoke Access
- Access Expiry Management
- Audit Logs to Track File Activities

## Technologies Used
- Java
- Java Swing
- Oracle SQL
- JDBC
- Maven
- SHA-256
- PBKDF2

## Database Configuration

Set the Oracle database connection URL in PowerShell:

```powershell
$env:DB_URL="jdbc:oracle:thin:@localhost:1521:ORCL"
```

Configure your database username and password securely before running the application.

## How to Run
1. Install Java 17 or later.
2. Install Maven.
3. Configure Oracle Database.
4. Set the database connection details.
5. Open the project in VS Code or an IDE.
6. Build and run the Maven project.

## Project Structure
- `src/` – Java source code
- `database/` – Database scripts
- `storage/` – Local file storage (not included in GitHub)
- `pom.xml` – Maven dependencies
- `README.md` – Project documentation

## Project Purpose
This project demonstrates secure file sharing, temporary access permissions, user authentication, and activity tracking using Java and Oracle SQL.
