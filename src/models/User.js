import { DataTypes, Model } from 'sequelize';
import { sequelize } from '../config/database.js';
import { encryptAESGCM, decryptAESGCM } from '../services/crypto.service.js';

class User extends Model {
  // Getter virtual para obtener el dato sensible del perfil descifrado en memoria
  get decryptedSensitiveData() {
    if (!this.encryptedSensitiveProfileData) return null;
    try {
      return decryptAESGCM(this.encryptedSensitiveProfileData, this.id);
    } catch {
      return '[Error al descifrar dato sensible]';
    }
  }

  // Método seguro para serializar datos a enviar al cliente (evita fugar contraseñas o hashes)
  toSafeJSON() {
    return {
      id: this.id,
      name: this.name,
      email: this.email,
      role: this.role,
      sensitiveProfileData: this.decryptedSensitiveData,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt
    };
  }
}

User.init(
  {
    id: {
      type: DataTypes.UUID,
      defaultValue: DataTypes.UUIDV4,
      primaryKey: true
    },
    name: {
      type: DataTypes.STRING(100),
      allowNull: false
    },
    email: {
      type: DataTypes.STRING(150),
      allowNull: false,
      unique: true,
      validate: {
        isEmail: true
      }
    },
    passwordHash: {
      type: DataTypes.STRING(255),
      allowNull: false
    },
    role: {
      type: DataTypes.ENUM('user', 'admin'),
      defaultValue: 'user',
      allowNull: false
    },
    // Funcionalidad 6: Almacenamiento cifrado de un dato sensible del perfil (ej. Identificación fiscal / DNI / Seguro)
    encryptedSensitiveProfileData: {
      type: DataTypes.TEXT,
      allowNull: true
    }
  },
  {
    sequelize,
    modelName: 'User',
    tableName: 'users',
    timestamps: true
  }
);

export default User;
