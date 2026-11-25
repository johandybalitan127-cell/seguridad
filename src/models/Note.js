import { DataTypes, Model } from 'sequelize';
import { sequelize } from '../config/database.js';
import { encryptAESGCM, decryptAESGCM } from '../services/crypto.service.js';

class Note extends Model {
  // Helper para descifrar contenido
  get decryptedContent() {
    if (!this.encryptedContent) return null;
    try {
      return decryptAESGCM(this.encryptedContent, this.userId);
    } catch {
      return '[Error al descifrar contenido de la nota]';
    }
  }

  toSafeJSON() {
    return {
      id: this.id,
      title: this.title,
      content: this.decryptedContent,
      userId: this.userId,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt
    };
  }
}

Note.init(
  {
    id: {
      type: DataTypes.UUID,
      defaultValue: DataTypes.UUIDV4,
      primaryKey: true
    },
    title: {
      type: DataTypes.STRING(200),
      allowNull: false
    },
    // Funcionalidad 5: Almacenamiento cifrado de las notas con AES-256-GCM
    encryptedContent: {
      type: DataTypes.TEXT,
      allowNull: false
    },
    userId: {
      type: DataTypes.UUID,
      allowNull: false
    }
  },
  {
    sequelize,
    modelName: 'Note',
    tableName: 'notes',
    timestamps: true
  }
);

export default Note;
