-- Migration 001: monthly income history
--
-- mysql_init.sql only runs when the MySQL data volume is first created, so
-- databases that already exist (e.g. on EC2) need this run once by hand:
--
--   docker compose exec -T mysql sh -c 'mysql -u root -p"$MYSQL_ROOT_PASSWORD" debtsetgo' < migrations/001_income_history.sql
--
-- Safe to run more than once.

CREATE TABLE IF NOT EXISTS income_history (
    income_id       INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    effective_month DATE NOT NULL,            -- always the 1st of the month
    amount          DECIMAL(12,2) NOT NULL,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
        ON DELETE CASCADE,
    UNIQUE KEY unique_income_per_month (user_id, effective_month)
) ENGINE=InnoDB;
