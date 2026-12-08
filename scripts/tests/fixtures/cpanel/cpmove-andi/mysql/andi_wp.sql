-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: localhost    Database: andi_wp
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
DROP TABLE IF EXISTS `wp_options`;
CREATE TABLE `wp_options` (
  `option_id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `option_name` varchar(191) NOT NULL DEFAULT '',
  `option_value` longtext NOT NULL,
  PRIMARY KEY (`option_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
INSERT INTO `wp_options` VALUES (1,'siteurl','https://example.com'),(2,'upload_path','/home/andi/public_html/wp-content/uploads'),(3,'note','GRANT ALL; it''s fine');
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`andi_wp`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `wp_v` AS select `wp_options`.`option_name` AS `option_name` from `wp_options` */;
